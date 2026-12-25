use leynet_core::channel::AppScope;
use leynet_core::config::{AddressPlan, app_domain_from_namespace};
use leynet_core::identity::{Identity, format_contact_card};
use leynet_core::mesh::Access;
use leynet_core::rendezvous::{
    KIND_DATA, KIND_RENDEZVOUS, ROLE_JOINER, ROLE_OFFERER, ROLE_RESERVE, Registration,
    SelectorParity, SelectorPolicy,
};

use crate::abi;
use crate::identity::{
    derive_app_domain, derive_profile_identity, generate_identity, identity_from_secret_bytes,
    validate_contact_card,
};
use crate::mesh::{ChannelProfileConfig, MeshEvent, WasmContactInput, WasmMesh};
use crate::pairing::{PairingStep, WasmJoiner, WasmOfferer, format_pair_code, parse_pair_code};

fn exchange_all_datagrams(a: &mut WasmMesh, b: &mut WasmMesh, now_ms: u64) -> Vec<MeshEvent> {
    let mut events = Vec::new();
    for _ in 0..128 {
        let out_a = a.drain_outbound();
        let out_b = b.drain_outbound();
        if out_a.is_empty() && out_b.is_empty() {
            break;
        }
        for d in out_a {
            assert_eq!(d.peer_id, b.id());
            let step = b.ingest_datagram(Some(a.id()), &d.bytes, now_ms).unwrap();
            events.extend(step.events);
        }
        for d in out_b {
            assert_eq!(d.peer_id, a.id());
            let step = a.ingest_datagram(Some(b.id()), &d.bytes, now_ms).unwrap();
            events.extend(step.events);
        }
    }
    events
}

#[test]
fn identity_generation_derivation_and_card_validation() {
    let generated = generate_identity().unwrap();
    let secret = hex::decode(generated.secret_hex.as_str()).unwrap();
    let loaded = identity_from_secret_bytes(&secret).unwrap();
    assert_eq!(loaded.card, generated.card);
    assert_eq!(loaded.id, generated.id);
    assert_eq!(loaded.public_key_hex, generated.public_key_hex);

    let validated = validate_contact_card(&format!("  {} \n", generated.card)).unwrap();
    assert_eq!(validated.card, generated.card);
    assert_eq!(validated.id, generated.id);

    // Reject noncanonical >= 2^255 - 19 and zero keys.
    let mut modulus = [0xffu8; 32];
    modulus[31] = 0x7f;
    modulus[0] = 0xed;
    assert!(validate_contact_card(&format_contact_card(&modulus)).is_err());
    assert!(validate_contact_card(&format_contact_card(&[0u8; 32])).is_err());
    assert!(validate_contact_card("bad1-0000").is_err());
    assert!(validate_contact_card(&"a".repeat(200)).is_err());

    // Profile derivation isolates keys by salt.
    let p1 = derive_profile_identity(&secret, &[1u8; 16]).unwrap();
    let p2 = derive_profile_identity(&secret, &[2u8; 16]).unwrap();
    assert_ne!(p1.id, generated.id);
    assert_ne!(p1.id, p2.id);
    assert_eq!(
        p1.card,
        derive_profile_identity(&secret, &[1u8; 16]).unwrap().card
    );

    assert!(derive_app_domain("").is_err());
    assert_eq!(
        derive_app_domain("example.org/app/v1").unwrap(),
        app_domain_from_namespace("example.org/app/v1")
    );
}

#[test]
fn pair_code_and_deep_link_roundtrip_and_rejection() {
    let formatted = format_pair_code("meet.example.org", "47981234").unwrap();
    assert_eq!(
        formatted.pair_code.as_str(),
        "lyn1/meet.example.org/47981234"
    );
    assert!(formatted.deep_link.starts_with("leynet://pair/"));

    let from_code = parse_pair_code(&formatted.pair_code).unwrap();
    assert_eq!(from_code.endpoint, "meet.example.org");
    assert_eq!(from_code.digits.as_str(), "47981234");

    let from_link = parse_pair_code(&formatted.deep_link).unwrap();
    assert_eq!(from_link.endpoint, "meet.example.org");
    assert_eq!(from_link.digits.as_str(), "47981234");
    assert_eq!(from_link.pair_code.as_str(), formatted.pair_code.as_str());

    // Local loopback private endpoint is permitted; public IP literal is rejected.
    assert!(format_pair_code("127.0.0.1:48774", "12345678").is_ok());
    assert!(format_pair_code("203.0.113.10:48774", "12345678").is_err());
    assert!(format_pair_code("meet.example.org", "1234567x").is_err());
    assert!(parse_pair_code("leynet://pair/zzzz").is_err());
    assert!(parse_pair_code(&"x".repeat(5000)).is_err());
}

#[test]
fn full_spake2_pairing_and_retry_budget() {
    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let domain = app_domain_from_namespace("example.org/wasm-pair/v1");
    let policy = SelectorPolicy::new(b'2', b'7', SelectorParity::Odd).unwrap();

    let mut offerer = WasmOfferer::new(alice.public_key(), domain, 5, policy).unwrap();
    let reserve_frame = offerer.reserve_registration_frame().unwrap();
    let decoded_reserve = Registration::decode(&reserve_frame).unwrap();
    assert_eq!(decoded_reserve.kind, KIND_RENDEZVOUS);
    assert_eq!(decoded_reserve.role, ROLE_RESERVE);
    assert_eq!(decoded_reserve.purpose, 5);
    assert_eq!(decoded_reserve.app_domain, domain);

    // Switch assigns selector slot "49" (matches 2..=7 and odd).
    let step = offerer.step(&[1, b'4', b'9']).unwrap();
    let final_code = match step {
        PairingStep::Reserved { code } => code,
        _ => panic!("expected Reserved step"),
    };
    assert!(final_code.starts_with("49"));

    let mut code_bytes = [0u8; 8];
    code_bytes.copy_from_slice(final_code.as_bytes());
    let mut joiner = WasmJoiner::new(bob.public_key(), domain, 5, code_bytes).unwrap();
    let join_frame = joiner.registration_frame().unwrap();
    let decoded_join = Registration::decode(&join_frame).unwrap();
    assert_eq!(decoded_join.kind, KIND_RENDEZVOUS);
    assert_eq!(decoded_join.role, ROLE_JOINER);
    assert_eq!(&decoded_join.room[..2], b"49");

    // Switch acknowledges joiner and sends [2] match to both sides.
    assert!(matches!(
        joiner.step(&[1]).unwrap(),
        PairingStep::Registered
    ));
    assert!(matches!(offerer.step(&[2]).unwrap(), PairingStep::Matched));
    let magic_out = match joiner.step(&[2]).unwrap() {
        PairingStep::Send {
            outbound_hex,
            matched,
        } => {
            assert!(matched);
            hex::decode(outbound_hex).unwrap()
        }
        _ => panic!("expected Send(LNJ1)"),
    };
    assert_eq!(magic_out, b"LNJ1");

    // Step 2: Offerer receives LNJ1, emits 66-byte offerer_hello.
    let offerer_hello = match offerer.step(&magic_out).unwrap() {
        PairingStep::Send { outbound_hex, .. } => hex::decode(outbound_hex).unwrap(),
        _ => panic!("expected offerer hello"),
    };
    assert_eq!(offerer_hello.len(), 66);

    // Step 3: Joiner receives offerer_hello, emits 98-byte joiner_hello || joiner_proof.
    let joiner_response = match joiner.step(&offerer_hello).unwrap() {
        PairingStep::Send { outbound_hex, .. } => hex::decode(outbound_hex).unwrap(),
        _ => panic!("expected joiner response"),
    };
    assert_eq!(joiner_response.len(), 98);

    // Step 4: Offerer verifies joiner proof FIRST, then releases 32-byte offerer_proof on confirm().
    let (offerer_peer_card, offerer_secret) = match offerer.step(&joiner_response).unwrap() {
        PairingStep::Verified {
            peer_card,
            app_secret_hex,
            ..
        } => (peer_card, app_secret_hex),
        _ => panic!("expected Verified"),
    };
    assert_eq!(offerer_peer_card, bob.contact());

    let offerer_proof = offerer.confirm().unwrap();
    assert_eq!(offerer_proof.len(), 32);

    // Joiner verifies offerer_proof and completes with matching app_secret.
    let (joiner_peer_card, joiner_secret) = match joiner.step(&offerer_proof).unwrap() {
        PairingStep::Complete {
            peer_card,
            app_secret_hex,
            ..
        } => (peer_card, app_secret_hex),
        _ => panic!("expected Complete"),
    };
    assert_eq!(joiner_peer_card, alice.contact());
    assert_eq!(offerer_secret.as_str(), joiner_secret.as_str());

    // Wrong code fails verification and enforces 3-attempt offer retry ceiling.
    let mut retry_offerer = WasmOfferer::new(
        alice.public_key(),
        domain,
        1,
        SelectorPolicy::unrestricted(),
    )
    .unwrap();
    let _ = retry_offerer.step(&[1, b'1', b'2']).unwrap();
    let r2 = retry_offerer.reset_for_retry().unwrap();
    assert_eq!(Registration::decode(&r2).unwrap().role, ROLE_OFFERER);
    let r3 = retry_offerer.reset_for_retry().unwrap();
    assert_eq!(Registration::decode(&r3).unwrap().role, ROLE_OFFERER);
    // 4th attempt is rejected with CodeExpired.
    assert!(retry_offerer.reset_for_retry().is_err());
}

#[test]
fn full_noise_kk_mesh_bilateral_lnr1_and_lnc1_large_messages_with_loss_and_reset() {
    let alice_id = Identity::generate().unwrap();
    let bob_id = Identity::generate().unwrap();
    let domain = app_domain_from_namespace("example.org/wasm-mesh/v1");
    let scope = AppScope::try_new(7).unwrap();

    let mut alice = WasmMesh::new(
        *alice_id.storage_key(),
        domain,
        vec![WasmContactInput {
            name: "Bob".into(),
            card: bob_id.contact(),
            access: Access::Full,
        }],
        AddressPlan::default(),
        ChannelProfileConfig::default(),
    )
    .unwrap();
    let mut bob = WasmMesh::new(
        *bob_id.storage_key(),
        domain,
        vec![WasmContactInput {
            name: "Alice".into(),
            card: alice_id.contact(),
            access: Access::Full,
        }],
        AddressPlan::default(),
        ChannelProfileConfig::default(),
    )
    .unwrap();

    // Verify bilateral LNR1 KIND_DATA registration frames share exact room and opposite polarities.
    let reg_a = alice.data_registration(bob.id()).unwrap();
    let reg_b = bob.data_registration(alice.id()).unwrap();
    assert_eq!(reg_a.room_hex, reg_b.room_hex);
    assert_ne!(reg_a.role, reg_b.role);
    assert_ne!(reg_a.is_offerer, reg_b.is_offerer);
    let decoded_a = Registration::decode(&hex::decode(&reg_a.frame_hex).unwrap()).unwrap();
    let decoded_b = Registration::decode(&hex::decode(&reg_b.frame_hex).unwrap()).unwrap();
    assert_eq!(decoded_a.kind, KIND_DATA);
    assert_eq!(decoded_b.kind, KIND_DATA);
    assert_eq!(decoded_a.room, decoded_b.room);
    assert_eq!(decoded_a.role + decoded_b.role, ROLE_OFFERER + ROLE_JOINER);

    // Establish Noise KK bidirectional sessions via tick + datagram exchange.
    let mut now = 1_766_000_000_000u64;
    let _ = alice.tick(now).unwrap();
    let _ = bob.tick(now).unwrap();
    exchange_all_datagrams(&mut alice, &mut bob, now);
    assert!(alice.is_peer_live(bob.id(), now));
    assert!(bob.is_peer_live(alice.id(), now));

    // Fail closed: opening channel without AppScope grant is denied.
    assert!(
        alice
            .open_channel(bob.id(), scope, 1, ChannelProfileConfig::default(), now)
            .is_err()
    );

    // Grant matching AppScope on both peers and open reliable LNC1 channel.
    alice.grant_app_scope(bob.id(), scope).unwrap();
    bob.grant_app_scope(alice.id(), scope).unwrap();

    let open_summary = alice
        .open_channel(bob.id(), scope, 42, ChannelProfileConfig::default(), now)
        .unwrap();
    assert_eq!(open_summary.channel_id, 42);
    let events = exchange_all_datagrams(&mut alice, &mut bob, now);
    assert!(events.iter().any(|e| matches!(
        e,
        MeshEvent::ChannelOpened {
            channel_id: 42,
            scope: 7,
            ..
        }
    )));

    // Send a 40 KiB multi-fragment message (35 fragments) from Alice -> Bob and verify exact reassembly.
    let large_payload: Vec<u8> = (0..(40 * 1024))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let _ = alice
        .send_message(bob.id(), scope, 42, 1, &large_payload, true, now)
        .unwrap();
    exchange_all_datagrams(&mut alice, &mut bob, now);

    let received = bob
        .recv_message()
        .expect("bob should receive 40 KiB message");
    assert_eq!(received.peer_id, alice.id());
    assert_eq!(received.scope, Some(scope));
    assert_eq!(received.channel_id, 42);
    assert_eq!(received.stream_id, 1);
    assert!(received.is_mutation);
    assert_eq!(received.payload, large_payload);

    // 1) Verify SACK fast-retransmit: drop fragment 1 of 5 (3+ later frames trigger immediate SACK repair).
    let fast_reply_payload: Vec<u8> = (0..6000).map(|i| ((i * 13) & 0xff) as u8).collect();
    let _ = bob
        .send_message(alice.id(), scope, 42, 2, &fast_reply_payload, false, now)
        .unwrap();
    let mut bob_dgrams = bob.drain_outbound();
    assert!(bob_dgrams.len() >= 4);
    bob_dgrams.remove(0);
    for d in bob_dgrams {
        let _ = alice
            .ingest_datagram(Some(bob.id()), &d.bytes, now)
            .unwrap();
    }
    exchange_all_datagrams(&mut alice, &mut bob, now);
    let fast_reply = alice
        .recv_message()
        .expect("alice should receive fast-retransmitted reply via SACK");
    assert_eq!(fast_reply.stream_id, 2);
    assert!(!fast_reply.is_mutation);
    assert_eq!(fast_reply.payload, fast_reply_payload);

    // 2) Verify RTO timeout retransmit via tick(): drop fragment 1 of 2 (fewer than 3 SACKs).
    let rto_payload: Vec<u8> = (0..1800).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
    let _ = bob
        .send_message(alice.id(), scope, 42, 3, &rto_payload, false, now)
        .unwrap();
    let mut rto_dgrams = bob.drain_outbound();
    assert_eq!(rto_dgrams.len(), 2);
    rto_dgrams.remove(0);
    for d in rto_dgrams {
        let _ = alice
            .ingest_datagram(Some(bob.id()), &d.bytes, now)
            .unwrap();
    }
    exchange_all_datagrams(&mut alice, &mut bob, now);
    assert!(alice.recv_message().is_none());

    // Advance time past retransmit interval -> Bob retransmits missing fragment -> Alice completes!
    now += 350;
    let _ = bob.tick(now).unwrap();
    exchange_all_datagrams(&mut alice, &mut bob, now);
    let rto_reply = alice
        .recv_message()
        .expect("alice should receive RTO-retransmitted reply");
    assert_eq!(rto_reply.stream_id, 3);
    assert!(!rto_reply.is_mutation);
    assert_eq!(rto_reply.payload, rto_payload);

    // Queue an unacknowledged mutation, then trigger explicit path reset -> ChannelReset reports stream 4.
    let _ = alice
        .send_message(bob.id(), scope, 42, 4, b"mutating-op", true, now)
        .unwrap();
    let _ = alice.drain_outbound(); // Drop on wire so stream 4 remains in flight.
    let reset_events = alice.reset_peer_path(bob.id(), now);
    assert_eq!(reset_events.len(), 1);
    match &reset_events[0] {
        MeshEvent::ChannelReset {
            channel_id,
            old_revision,
            new_revision,
            inflight_streams,
            ..
        } => {
            assert_eq!(*channel_id, 42);
            assert!(*new_revision > *old_revision);
            assert_eq!(inflight_streams.len(), 1);
            assert_eq!(inflight_streams[0].stream_id, 4);
            assert!(inflight_streams[0].is_mutation);
        }
        other => panic!("expected ChannelReset, got {other:?}"),
    }

    // Export & import full state JSON roundtrip preserves identity, contacts, and scopes.
    let exported = alice.export_state_json(true).unwrap();
    let restored = WasmMesh::import_state_json(&exported).unwrap();
    assert_eq!(restored.id(), alice.id());
    assert_eq!(restored.card(), alice.card());
    assert_eq!(restored.app_domain(), alice.app_domain());
    assert_eq!(restored.status(now).peers.len(), 1);

    // Public-only export omits secret_hex and cannot be imported directly.
    let public_only = alice.export_state_json(false).unwrap();
    assert!(!public_only.contains("secret_hex"));
    assert!(WasmMesh::import_state_json(&public_only).is_err());

    // Removing contact drops peer from roster cleanly.
    assert!(alice.remove_contact(bob.id()).unwrap());
    assert!(alice.status(now).peers.is_empty());
}

fn exchange_between(a: &mut WasmMesh, b: &mut WasmMesh, now_ms: u64) -> Vec<MeshEvent> {
    let mut events = Vec::new();
    for _ in 0..128 {
        let out_a = a.drain_outbound();
        let out_b = b.drain_outbound();
        if out_a.is_empty() && out_b.is_empty() {
            break;
        }
        for d in out_a {
            if d.peer_id == b.id() {
                let step = b.ingest_datagram(Some(a.id()), &d.bytes, now_ms).unwrap();
                events.extend(step.events);
            }
        }
        for d in out_b {
            if d.peer_id == a.id() {
                let step = a.ingest_datagram(Some(b.id()), &d.bytes, now_ms).unwrap();
                events.extend(step.events);
            }
        }
    }
    events
}

#[test]
fn add_and_remove_contact_preserve_other_live_sessions_and_monotonic_path_revision() {
    let app_domain = app_domain_from_namespace("example.org/roster-inplace/v1");
    let alice_id = generate_identity().unwrap();
    let bob_id = generate_identity().unwrap();
    let carol_id = generate_identity().unwrap();

    let mut alice = WasmMesh::new(
        *crate::identity::decode_secret_hex(&alice_id.secret_hex).unwrap(),
        app_domain,
        vec![WasmContactInput {
            name: "Bob".into(),
            card: bob_id.card.clone(),
            access: Access::Full,
        }],
        AddressPlan::default(),
        ChannelProfileConfig::default(),
    )
    .unwrap();
    let mut bob = WasmMesh::new(
        *crate::identity::decode_secret_hex(&bob_id.secret_hex).unwrap(),
        app_domain,
        vec![WasmContactInput {
            name: "Alice".into(),
            card: alice_id.card.clone(),
            access: Access::Full,
        }],
        AddressPlan::default(),
        ChannelProfileConfig::default(),
    )
    .unwrap();

    let now = 5_000_000u64;
    let scope = AppScope::try_new(7).unwrap();
    alice.grant_app_scope(bob.id(), scope).unwrap();
    bob.grant_app_scope(alice.id(), scope).unwrap();

    alice.tick(now).unwrap();
    bob.tick(now).unwrap();
    exchange_all_datagrams(&mut alice, &mut bob, now);
    assert!(alice.is_peer_live(bob.id(), now));
    assert!(bob.is_peer_live(alice.id(), now));

    // Advance Bob's path_revision several times so regression would be obvious.
    for step in 1..=4u64 {
        let _ = alice.reset_peer_path(bob.id(), now + step * 100);
        let _ = bob.reset_peer_path(alice.id(), now + step * 100);
    }
    let settled = now + 1_000;
    alice.tick(settled).unwrap();
    bob.tick(settled).unwrap();
    exchange_all_datagrams(&mut alice, &mut bob, settled);
    assert!(alice.is_peer_live(bob.id(), settled));

    let bob_rev_before = alice.effective_path_revision(bob.id()).unwrap();
    assert!(
        bob_rev_before >= 4,
        "expected rev >= 4, got {bob_rev_before}"
    );

    // Open an LNC1 channel with Bob before mutating unrelated peer Carol.
    alice
        .open_channel(
            bob.id(),
            scope,
            55,
            ChannelProfileConfig::default(),
            settled,
        )
        .unwrap();
    exchange_all_datagrams(&mut alice, &mut bob, settled);

    // Adding and removing Carol MUST NOT disrupt Bob's Noise session, channel, or revision.
    let carol_peer_id = alice
        .add_contact(WasmContactInput {
            name: "Carol".into(),
            card: carol_id.card.clone(),
            access: Access::Services,
        })
        .unwrap();
    assert_eq!(
        carol_peer_id,
        leynet_core::identity::Id::parse(&carol_id.id).unwrap()
    );
    assert!(alice.is_peer_live(bob.id(), settled));
    assert_eq!(
        alice.effective_path_revision(bob.id()),
        Some(bob_rev_before)
    );
    let tick_after_add = alice.tick(settled + 10).unwrap();
    assert!(
        tick_after_add.events.is_empty(),
        "unrelated peer reset: {:?}",
        tick_after_add.events
    );

    // Messages over Alice<->Bob's existing LNC1 channel still deliver seamlessly.
    alice
        .send_message(
            bob.id(),
            scope,
            55,
            1,
            b"still-live-after-add",
            false,
            settled + 20,
        )
        .unwrap();
    exchange_between(&mut alice, &mut bob, settled + 20);
    assert_eq!(bob.recv_message().unwrap().payload, b"still-live-after-add");

    assert!(alice.remove_contact(carol_peer_id).unwrap());
    assert!(alice.is_peer_live(bob.id(), settled + 30));
    assert_eq!(
        alice.effective_path_revision(bob.id()),
        Some(bob_rev_before)
    );
    alice
        .send_message(
            bob.id(),
            scope,
            55,
            2,
            b"still-live-after-remove",
            false,
            settled + 40,
        )
        .unwrap();
    exchange_between(&mut alice, &mut bob, settled + 40);
    assert_eq!(
        bob.recv_message().unwrap().payload,
        b"still-live-after-remove"
    );

    // Updating Bob's access level fences Bob's channel and strictly advances Bob's path_revision.
    alice
        .add_contact(WasmContactInput {
            name: "Bob".into(),
            card: bob_id.card.clone(),
            access: Access::Services,
        })
        .unwrap();
    let bob_rev_after_access = alice.effective_path_revision(bob.id()).unwrap();
    assert!(bob_rev_after_access > bob_rev_before);
    let fenced = alice.tick(settled + 50).unwrap();
    assert!(matches!(
        fenced.events.as_slice(),
        [MeshEvent::ChannelReset { old_revision, new_revision, .. }]
            if *old_revision == bob_rev_before && *new_revision == bob_rev_after_access
    ));

    // Removing and re-adding Bob must never regress path_revision.
    assert!(alice.remove_contact(bob.id()).unwrap());
    alice
        .add_contact(WasmContactInput {
            name: "Bob".into(),
            card: bob_id.card,
            access: Access::Full,
        })
        .unwrap();
    let bob_rev_readded = alice.effective_path_revision(bob.id()).unwrap();
    assert!(
        bob_rev_readded > bob_rev_after_access,
        "re-added peer regressed path_revision: {bob_rev_readded} <= {bob_rev_after_access}"
    );
}

#[test]
fn c_abi_allocator_handles_errors_and_roundtrip() {
    // Version query via both null and output buffer.
    let ver_len = unsafe { abi::leynet_wasm_version(std::ptr::null_mut(), 0) };
    assert!(ver_len > 0);
    let mut ver_buf = vec![0u8; ver_len as usize];
    let written = unsafe { abi::leynet_wasm_version(ver_buf.as_mut_ptr(), ver_buf.len()) };
    assert_eq!(written, ver_len);
    assert_eq!(
        std::str::from_utf8(&ver_buf).unwrap(),
        env!("CARGO_PKG_VERSION")
    );

    // Allocator bounds and safe double-free handling.
    assert!(abi::wasm_alloc(0).is_null());
    assert!(abi::wasm_alloc(abi::MAX_ALLOC_BYTES + 1).is_null());
    let ptr = abi::wasm_alloc(32);
    assert!(!ptr.is_null());
    unsafe {
        std::ptr::write_bytes(ptr, 0xaa, 32);
        abi::wasm_dealloc(ptr, 32);
        // Second dealloc is a safe no-op.
        abi::wasm_dealloc(ptr, 32);
    }

    // Invalid handle fails cleanly and records redacted error message.
    assert!(abi::leynet_wasm_mesh_destroy(999_999) < 0);
    let err_len = unsafe { abi::leynet_wasm_last_error(std::ptr::null_mut(), 0) };
    assert!(err_len > 0);
    let mut err_buf = vec![0u8; err_len as usize];
    let err_written = unsafe { abi::leynet_wasm_last_error(err_buf.as_mut_ptr(), err_buf.len()) };
    assert_eq!(err_written, err_len);
    let err_text = std::str::from_utf8(&err_buf).unwrap();
    assert!(err_text.contains("invalid_handle"));

    // Generate identity via C-ABI and clear result buffer afterward.
    let res_len = abi::leynet_wasm_identity_generate();
    assert!(res_len > 0);
    // Succeeding ABI calls must clear the raw last_error buffer too.
    assert_eq!(abi::leynet_wasm_last_error_len(), 0);
    let result_bytes = unsafe {
        std::slice::from_raw_parts(abi::leynet_wasm_result_ptr(), abi::leynet_wasm_result_len())
            .to_vec()
    };
    abi::leynet_wasm_clear_result();
    assert_eq!(abi::leynet_wasm_result_len(), 0);
    let parsed: serde_json::Value = serde_json::from_slice(&result_bytes).unwrap();
    assert!(parsed["card"].as_str().unwrap().starts_with("lyn1-"));
    assert_eq!(parsed["id"].as_str().unwrap().len(), 16);
}

#[test]
fn revoke_scope_and_remove_contact_purge_queued_inbound_messages() {
    let app_domain = app_domain_from_namespace("example.org/purge-inbound/v1");
    let alice_id = generate_identity().unwrap();
    let bob_id = generate_identity().unwrap();
    let scope_a = AppScope::try_new(5).unwrap();
    let scope_b = AppScope::try_new(6).unwrap();

    let mut alice = WasmMesh::new(
        *crate::identity::decode_secret_hex(&alice_id.secret_hex).unwrap(),
        app_domain,
        vec![WasmContactInput {
            name: "Bob".into(),
            card: bob_id.card.clone(),
            access: Access::Full,
        }],
        AddressPlan::default(),
        ChannelProfileConfig::default(),
    )
    .unwrap();
    let mut bob = WasmMesh::new(
        *crate::identity::decode_secret_hex(&bob_id.secret_hex).unwrap(),
        app_domain,
        vec![WasmContactInput {
            name: "Alice".into(),
            card: alice_id.card.clone(),
            access: Access::Full,
        }],
        AddressPlan::default(),
        ChannelProfileConfig::default(),
    )
    .unwrap();

    let now = 1_766_000_000_000u64;
    let _ = alice.tick(now).unwrap();
    let _ = bob.tick(now).unwrap();
    exchange_between(&mut alice, &mut bob, now);
    for sc in [scope_a, scope_b] {
        alice.grant_app_scope(bob.id(), sc).unwrap();
        bob.grant_app_scope(alice.id(), sc).unwrap();
    }
    alice
        .open_channel(bob.id(), scope_a, 1, ChannelProfileConfig::default(), now)
        .unwrap();
    alice
        .open_channel(bob.id(), scope_b, 2, ChannelProfileConfig::default(), now)
        .unwrap();
    exchange_between(&mut alice, &mut bob, now);

    // Queue messages on both scopes on Bob without draining them yet.
    alice
        .send_message(bob.id(), scope_a, 1, 1, b"revoked-scope", false, now)
        .unwrap();
    alice
        .send_message(bob.id(), scope_b, 2, 1, b"kept-scope", false, now)
        .unwrap();
    exchange_between(&mut alice, &mut bob, now);

    // Revoking scope_a must purge only scope_a's queued message.
    bob.revoke_app_scope(alice.id(), scope_a);
    let kept = bob.recv_message().expect("scope_b message should remain");
    assert_eq!(kept.scope, Some(scope_b));
    assert_eq!(kept.payload, b"kept-scope");
    assert!(bob.recv_message().is_none());

    // Queue another message on scope_b and remove contact -> must purge it.
    alice
        .send_message(bob.id(), scope_b, 2, 2, b"removed-peer", false, now)
        .unwrap();
    exchange_between(&mut alice, &mut bob, now);
    assert!(bob.remove_contact(alice.id()).unwrap());
    assert!(bob.recv_message().is_none());
}

/// Two peers on a link with a delay, in simulated time. Peer 0 sends.
struct Link {
    peers: [WasmMesh; 2],
    scope: AppScope,
    now: u64,
    flying: std::collections::VecDeque<(u64, usize, Vec<u8>)>,
    up: bool,
    /// How many of the next large enough packets from peer 0 get lost.
    lose: usize,
    /// How many of all packets get lost, always the same ones.
    loss_per_mille: u32,
    random: u32,
    /// Whether peer 1 reads what arrived, as the TypeScript client does at once.
    reading: bool,
    /// The messages that peer 1 read, by channel.
    read: std::collections::BTreeMap<u32, Vec<u32>>,
    sent: std::collections::BTreeMap<u32, u32>,
}

impl Link {
    fn new(channels: u32) -> Self {
        let domain = app_domain_from_namespace("example.org/link/v1");
        let wide = ChannelProfileConfig {
            initial_credit: 1024,
            max_outbound_queue: 4096,
            ..Default::default()
        };
        let ids = [Identity::generate().unwrap(), Identity::generate().unwrap()];
        let peer = |me: usize| {
            let contact = WasmContactInput {
                name: "Other".into(),
                card: ids[1 - me].contact(),
                access: Access::Full,
            };
            let secret = *ids[me].storage_key();
            WasmMesh::new(secret, domain, vec![contact], AddressPlan::default(), wide).unwrap()
        };
        let mut link = Self {
            peers: [peer(0), peer(1)],
            scope: AppScope::try_new(7).unwrap(),
            now: 1_766_000_000_000,
            flying: Default::default(),
            up: true,
            lose: 0,
            loss_per_mille: 0,
            random: 1,
            reading: true,
            read: Default::default(),
            sent: Default::default(),
        };
        link.run(500);
        let [a, b] = &mut link.peers;
        a.grant_app_scope(b.id(), link.scope).unwrap();
        b.grant_app_scope(a.id(), link.scope).unwrap();
        for channel in 1..=channels {
            a.open_channel(b.id(), link.scope, channel, wide, link.now)
                .unwrap();
        }
        link.run(500);
        link
    }

    fn collect(&mut self, from: usize) {
        for packet in self.peers[from].drain_outbound() {
            let large = from == 0 && packet.bytes.len() > 90;
            self.random = self
                .random
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            if large && self.lose > 0 {
                self.lose -= 1;
            } else if self.up && (self.random >> 16) % 1000 >= self.loss_per_mille {
                self.flying
                    .push_back((self.now + 30, 1 - from, packet.bytes));
            }
        }
    }

    fn read_all(&mut self) {
        while let Some(message) = self.peers[1].recv_message() {
            let number = message.payload[..4].try_into().unwrap();
            self.read
                .entry(message.channel_id)
                .or_default()
                .push(u32::from_be_bytes(number));
        }
    }

    fn run(&mut self, milliseconds: u64) {
        for _ in 0..milliseconds / 5 {
            self.now += 5;
            for me in 0..2 {
                if self.now.is_multiple_of(25) {
                    self.peers[me].tick(self.now).unwrap();
                }
                self.collect(me);
            }
            while self.flying.front().is_some_and(|(at, ..)| *at <= self.now) {
                let (_, to, bytes) = self.flying.pop_front().unwrap();
                let from = self.peers[1 - to].id();
                // The TypeScript client ignores a packet that fails.
                let _ = self.peers[to].ingest_datagram(Some(from), &bytes, self.now);
                self.collect(to);
                if self.reading {
                    self.read_all();
                }
            }
        }
    }

    /// Sends numbered messages while there is room. Returns the packets that
    /// are on their way.
    fn send(&mut self, channel: u32, count: u32, size: usize) -> usize {
        let to = self.peers[1].id();
        let next = self.sent.entry(channel).or_default();
        let mut inflight = 0;
        for _ in 0..count {
            let mut data = next.to_be_bytes().to_vec();
            data.resize(size, 0);
            let sent =
                self.peers[0].send_message(to, self.scope, channel, 1, &data, true, self.now);
            let Ok(sent) = sent else { break };
            inflight = sent.inflight;
            *next += 1;
        }
        self.collect(0);
        inflight
    }

    /// Everything arrived, once and in order.
    fn check(&mut self) {
        self.read_all();
        for (channel, sent) in &self.sent {
            let read = self.read.get(channel).cloned().unwrap_or_default();
            assert_eq!(read.len(), *sent as usize, "messages on channel {channel}");
            assert!(
                read.iter().copied().eq(0..*sent),
                "order on channel {channel}"
            );
        }
    }
}

#[test]
fn a_lost_packet_never_costs_the_messages_behind_it() {
    let mut link = Link::new(1);
    for round in 0.. {
        assert!(round < 200, "the window stayed small");
        let window = link.send(1, 1024, 40);
        link.run(40);
        if window > 900 {
            break;
        }
    }
    link.run(1000);
    link.check();

    // One lost packet holds up hundreds of small messages, all at once.
    for _ in 0..2 {
        link.lose = 1;
        link.send(1, 1024, 40);
        link.run(3000);
        assert_eq!(link.lose, 0);
        link.check();
    }

    // The same while nobody reads.
    link.reading = false;
    link.send(1, 1024, 40);
    link.run(1000);
    link.reading = true;
    link.read_all();
    link.run(5000);
    link.check();
}

#[test]
fn a_tick_that_has_more_to_send_than_the_queue_holds_goes_on() {
    const CHANNELS: u32 = 3;
    let mut link = Link::new(CHANNELS);
    for round in 0.. {
        assert!(round < 200, "the windows stayed small");
        let waiting: usize = (1..=CHANNELS).map(|c| link.send(c, 400, 1100)).sum();
        if waiting > crate::mesh::MAX_OUTBOUND_DATAGRAMS {
            break;
        }
        link.run(40);
    }

    // The device sleeps. Then every packet is due again in the same tick.
    link.up = false;
    link.flying.clear();
    link.run(200);
    link.now += 2000;
    link.run(1000);
    link.up = true;
    link.run(20_000);
    link.check();
}

#[test]
fn a_message_that_was_refused_never_arrives_later() {
    let mut link = Link::new(1);
    link.send(1, 3, 40);
    link.run(500);
    // Without the other side, the keys expire after five minutes.
    link.up = false;
    link.run(310_000);
    let to = link.peers[1].id();
    let sent = link.peers[0].send_message(to, link.scope, 1, 1, &[0; 4], true, link.now);
    assert!(sent.is_err());
    link.collect(0);
    link.up = true;
    link.run(30_000);
    assert!(link.peers[0].is_peer_live(to, link.now));
    // An application sends a message again after an error.
    link.check();
}

#[test]
fn a_slow_reader_makes_the_sender_wait() {
    const TOTAL: u32 = 60;
    const LIMIT: usize = 512 * 1024;
    let mut link = Link::new(1);
    link.loss_per_mille = 30;
    link.reading = false;
    let (from, to, scope) = (link.peers[0].id(), link.peers[1].id(), link.scope);
    let (mut sent, mut read, mut waiting, mut most) = (0, 0, 0usize, 0);
    let mut count = |link: &mut Link, messages: usize| {
        most = most.max(messages);
        let excess = (messages * 65536).saturating_sub(LIMIT).div_ceil(1200);
        let now = link.now;
        link.peers[1].set_channel_unread(from, scope, 1, excess, now)
    };
    let mut next = link.now;
    let data = vec![0u8; 65536];
    while read < TOTAL {
        while sent < TOTAL
            && link.peers[0]
                .send_message(to, scope, 1, 1, &data, true, link.now)
                .is_ok()
        {
            sent += 1;
        }
        link.collect(0);
        link.run(5);
        assert!(link.now - next < 60_000, "the sender forgot the reader");
        while link.peers[1].recv_message().is_some() {
            waiting += 1;
            count(&mut link, waiting).unwrap();
        }
        // It needs two seconds for each message.
        if waiting > 0 && link.now >= next + 2000 {
            next = link.now;
            (read, waiting) = (read + 1, waiting - 1);
            count(&mut link, waiting).unwrap();
        }
    }
    // What it may keep waiting, and one window that was on its way.
    let window = 1024 * 1200;
    assert!(
        most <= (LIMIT + window) / 65536 + 2,
        "{most} messages waited"
    );
}

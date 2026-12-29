use super::*;
use crate::config::MeshConfig;
use crate::identity::Identity;
use crate::mesh::{Access, Action, Contact, Mesh};
use std::net::{Ipv4Addr, SocketAddr};

const SCOPE_ALPHA: AppScope = AppScope::try_new(1).unwrap();
const SCOPE_BETA: AppScope = AppScope::try_new(2).unwrap();

fn test_id(byte: u8) -> Id {
    Id::from_bytes([byte; 8])
}

fn default_test_profile() -> ChannelProfile {
    ChannelProfile {
        max_message_bytes: 64 * 1024,
        initial_credit: 32,
        max_outbound_queue: 96,
        retransmit_interval: Duration::from_millis(200),
        max_retransmits: 12,
    }
}

#[test]
fn scope_zero_is_rejected() {
    assert!(AppScope::try_new(0).is_none());
    assert!(AppScope::from_wire_tag(0).is_err());
    assert_eq!(AppScope::from_wire_tag(42).unwrap().wire_tag(), 42);
}

#[test]
fn fragments_reorders_retransmits_and_respects_credit_bounds() {
    let now = Instant::now();
    let peer_a = test_id(0xaa);
    let peer_b = test_id(0xbb);
    let profile = ChannelProfile {
        max_message_bytes: 16 * 1024,
        initial_credit: 2,
        max_outbound_queue: 16,
        retransmit_interval: Duration::from_millis(100),
        max_retransmits: 4,
    };
    let mut sender = ChannelSession::new(peer_b, SCOPE_ALPHA, 0, 7, profile).unwrap();
    let mut receiver = ChannelSession::new(peer_a, SCOPE_ALPHA, 0, 7, profile).unwrap();

    let open = sender.open_frame().unwrap();
    let ChannelEvent::Opened { ack_frame } = receiver.receive_frame(&open, 0, now).unwrap() else {
        panic!("expected Opened");
    };
    sender.receive_frame(&ack_frame, 0, now).unwrap();

    let payload: Vec<u8> = (0..3100usize).map(|i| (i % 251) as u8).collect();
    let batch1 = sender.send_message(1, &payload, false, now).unwrap();
    assert_eq!(batch1.len(), 2);
    assert_eq!(sender.queued_count(), 1);

    let ChannelEvent::AckOnly { ack_frame: sack } =
        receiver.receive_frame(&batch1[1], 0, now).unwrap()
    else {
        panic!("expected AckOnly");
    };
    sender.receive_frame(&sack, 0, now).unwrap();
    assert_eq!(sender.inflight_count(), 1);

    let later = now + Duration::from_millis(150);
    let retrans = sender.poll_retransmits(later).unwrap();
    assert_eq!(retrans.len(), 1);

    let ChannelEvent::AckOnly { ack_frame: ack2 } =
        receiver.receive_frame(&retrans[0], 0, later).unwrap()
    else {
        panic!("expected AckOnly");
    };
    let ChannelEvent::OutboundReady { frames: batch2 } =
        sender.receive_frame(&ack2, 0, later).unwrap()
    else {
        panic!("expected OutboundReady");
    };
    assert_eq!(batch2.len(), 1);

    let ChannelEvent::Messages {
        messages,
        ack_frame: ack3,
    } = receiver.receive_frame(&batch2[0], 0, later).unwrap()
    else {
        panic!("expected Messages");
    };
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].stream_id, 1);
    assert!(!messages[0].is_mutation);
    assert_eq!(messages[0].payload, payload);

    sender.receive_frame(&ack3, 0, later).unwrap();
    assert_eq!(sender.inflight_count(), 0);
    assert_eq!(sender.queued_count(), 0);
}

#[test]
fn selective_ack_does_not_overcommit_remaining_delivery_slots() -> Result<()> {
    let now = Instant::now();
    let mut tx = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?;
    let mut rx = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, default_test_profile())?;
    rx.receive_frame(&tx.open_frame()?, 0, now)?;
    let mut frames = vec![];
    for id in 0..3 {
        frames.push(tx.send_message(1, &[id], true, now)?.remove(0));
    }
    let last = ChannelFrame::decode(&frames[2])?;
    assert!(!rx.can_receive(&last.as_ref(), 2));
    assert!(rx.can_receive(&last.as_ref(), 3));
    rx.receive_frame(&frames[2], 0, now)?;
    rx.receive_frame(&frames[0], 0, now)?;
    assert!(rx.can_receive(&ChannelFrameRef::decode(&frames[1])?, 2));
    let ChannelEvent::Messages { messages, .. } = rx.receive_frame(&frames[1], 0, now)? else {
        return Err(Error::State);
    };
    assert_eq!(messages.len(), 2);
    assert!(rx.can_receive(&last.as_ref(), 0));
    Ok(())
}

#[test]
fn sack_repairs_one_hole_before_timeout() -> Result<()> {
    let now = Instant::now();
    let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?
        .with_congestion_control();
    let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, default_test_profile())?;
    b.receive_frame(&a.open_frame()?, 0, now)?;
    let packets = a.send_message(1, &[42; 4096], true, now)?;
    assert_eq!(packets.len(), 4);
    for (index, packet) in packets.iter().enumerate().skip(1) {
        let ack = match b.receive_frame(packet, 0, now)? {
            ChannelEvent::Messages { ack_frame, .. } | ChannelEvent::AckOnly { ack_frame } => {
                ack_frame
            }
            _ => panic!(),
        };
        for attempt in 0..2 {
            let ChannelEvent::OutboundReady { frames } = a.receive_frame(&ack, 0, now)? else {
                panic!()
            };
            if index == 3 && attempt == 0 {
                assert_eq!(frames, packets[..1]);
            } else {
                assert!(frames.is_empty());
            }
        }
    }
    assert_eq!(a.fast_retransmits(), 1);
    assert!(
        matches!(b.receive_frame(&packets[0],0,now)?,ChannelEvent::Messages{messages,..} if messages.len()==1)
    );
    Ok(())
}
#[test]
fn sack_repairs_every_hole_in_a_wide_window_in_one_round_trip() -> Result<()> {
    let now = Instant::now();
    let profile = ChannelProfile {
        initial_credit: MAX_WINDOW,
        max_outbound_queue: 4096,
        max_message_bytes: 4 << 20,
        ..default_test_profile()
    };
    let mut a =
        ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, profile)?.with_congestion_control();
    let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, profile)?;
    b.receive_frame(&a.open_frame()?, 0, now)?;
    let body = vec![9; 1500 * MAX_FRAME_PAYLOAD];
    let mut wire = VecDeque::from(a.send_message(1, &body, true, now)?);
    let (mut at, mut lost, mut widest, mut done) = (now, 0, 0, false);
    for round in 0..64 {
        at += Duration::from_millis(50);
        let mut replies = vec![];
        for (n, frame) in std::mem::take(&mut wire).into_iter().enumerate() {
            // Drop scattered frames once the window is wide.
            if round == 7 && n % 97 == 5 {
                lost += 1;
                continue;
            }
            match b.receive_frame(&frame, 0, at)? {
                ChannelEvent::AckOnly { ack_frame } => replies.push(ack_frame),
                ChannelEvent::Messages {
                    messages,
                    ack_frame,
                } => {
                    done = messages[0].payload == body;
                    replies.push(ack_frame);
                }
                _ => return Err(Error::State),
            }
        }
        for ack in replies {
            widest = widest.max(ack.len() - HEADER_LEN);
            if let ChannelEvent::OutboundReady { frames } = a.receive_frame(&ack, 0, at)? {
                wire.extend(frames);
            }
        }
        assert!(
            a.poll_retransmits(at)?.is_empty(),
            "timeout in round {round}"
        );
    }
    assert!(done && lost >= 5 && widest > 64, "{done} {lost} {widest}");
    assert_eq!(a.fast_retransmits(), lost);
    Ok(())
}

#[test]
fn the_first_ack_sets_the_peer_window() -> Result<()> {
    let now = Instant::now();
    let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?;
    let small = ChannelProfile {
        initial_credit: 2,
        ..default_test_profile()
    };
    let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, small)?;
    let ChannelEvent::Opened { ack_frame } = b.receive_frame(&a.open_frame()?, 0, now)? else {
        return Err(Error::State);
    };
    a.receive_frame(&ack_frame, 0, now)?;
    assert_eq!(a.send_message(1, &[1; 9000], true, now)?.len(), 2);
    let wide = ChannelProfile {
        initial_credit: MAX_WINDOW + 1,
        ..small
    };
    assert!(ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, wide).is_err());
    Ok(())
}

#[test]
fn adaptive_timer_excludes_ambiguous_and_duplicate_acks() -> Result<()> {
    let now = Instant::now();
    let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?
        .with_congestion_control();
    let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, default_test_profile())?;
    b.receive_frame(&a.open_frame()?, 0, now)?;
    let send = a.send_message(1, b"first", true, now)?;
    let ChannelEvent::Messages { ack_frame, .. } = b.receive_frame(&send[0], 0, now)? else {
        panic!()
    };
    a.receive_frame(&ack_frame, 0, now + Duration::from_millis(80))?;
    assert_eq!(a.smoothed_rtt(), Some(Duration::from_millis(80)));
    assert_eq!(a.retransmit_timeout(), Duration::from_millis(240));
    let t = now + Duration::from_secs(1);
    a.send_message(1, b"second", true, t)?;
    assert!(
        a.poll_retransmits(t + Duration::from_millis(239))?
            .is_empty()
    );
    let later = t + Duration::from_millis(240);
    let retry = a.poll_retransmits(later)?;
    assert_eq!(a.retransmit_timeout(), Duration::from_millis(480));
    let ChannelEvent::Messages { ack_frame, .. } = b.receive_frame(&retry[0], 0, later)? else {
        panic!()
    };
    a.receive_frame(&ack_frame, 0, later)?;
    a.receive_frame(&ack_frame, 0, later + Duration::from_secs(2))?;
    assert_eq!(a.smoothed_rtt(), Some(Duration::from_millis(80)));
    assert_eq!(a.retransmit_timeout(), Duration::from_millis(480));
    Ok(())
}

#[test]
fn congestion_reduces_once_per_loss_window_and_recovers_on_new_acks() {
    let now = Instant::now();
    let mut sender = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())
        .unwrap()
        .with_congestion_control();
    sender.open_frame().unwrap();
    let data = vec![1; 12 * MAX_FRAME_PAYLOAD];
    let batch = sender.send_message(1, &data, false, now).unwrap();
    assert_eq!(batch.len(), 4);
    for attempt in 1..=2 {
        assert_eq!(
            sender
                .poll_retransmits(now + Duration::from_secs(attempt))
                .unwrap()
                .len(),
            4
        );
        assert_eq!(sender.congestion_window(), Some(2));
    }
    let mut ack = ChannelFrame::decode(&batch[0]).unwrap();
    ack.kind = FrameKind::Ack;
    ack.stream_id = 0;
    ack.seq = 0;
    ack.flags = 0;
    ack.payload.clear();
    for (seq, count) in [(4, 2), (4, 0), (6, 3)] {
        ack.ack_seq = seq;
        let ChannelEvent::OutboundReady { frames } = sender
            .receive_frame(&ack.encode().unwrap(), 0, now + Duration::from_secs(3))
            .unwrap()
        else {
            panic!("expected ACK")
        };
        assert_eq!(frames.len(), count);
    }
    assert_eq!(sender.congestion_window(), Some(3));
}

#[test]
fn path_revision_change_fences_inflight_mutations_without_replay() {
    let now = Instant::now();
    let mut sender =
        ChannelSession::new(test_id(0x11), SCOPE_ALPHA, 3, 9, default_test_profile()).unwrap();
    let _ = sender.open_frame().unwrap();

    let frames = sender
        .send_message(42, b"mutating-payload", true, now)
        .unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(sender.inflight_count(), 1);

    assert!(sender.on_path_revision(3).is_none());
    assert!(sender.is_active());

    let reset = sender
        .on_path_revision(4)
        .expect("path revision advance must trigger ChannelReset");
    assert_eq!(reset.old_revision, 3);
    assert_eq!(reset.new_revision, 4);
    assert_eq!(
        reset.inflight_streams,
        vec![InflightStreamOutcome {
            stream_id: 42,
            is_mutation: true,
        }]
    );
    assert!(!sender.is_active());
    assert_eq!(sender.inflight_count(), 0);
    assert!(
        sender
            .poll_retransmits(now + Duration::from_secs(5))
            .is_err()
    );
}

#[test]
fn mesh_enforces_explicit_app_scope_separately_from_access_full() {
    let host_id = Identity::generate().unwrap();
    let guest_id = Identity::generate().unwrap();
    let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40100));
    let guest_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40101));

    let mut host = Mesh::new(
        Identity::from_secret(*host_id.storage_key()).unwrap(),
        vec![Contact {
            name: "guest".into(),
            card: guest_id.contact(),
            access: Access::Full,
            automatic: false,
            endpoint: Some(guest_addr),
            via: None,
            meet: None,
        }],
        MeshConfig::default(),
    )
    .unwrap();
    let mut guest = Mesh::new(
        Identity::from_secret(*guest_id.storage_key()).unwrap(),
        vec![Contact {
            name: "host".into(),
            card: host_id.contact(),
            access: Access::Full,
            automatic: false,
            endpoint: Some(host_addr),
            via: None,
            meet: None,
        }],
        MeshConfig::default(),
    )
    .unwrap();

    let now = Instant::now();
    for pkt in host.tick(now) {
        if let Ok(Action::Send(reply)) = guest.receive(host_addr, &pkt.1, now) {
            host.receive(guest_addr, &reply.1, now).unwrap();
        }
    }
    for pkt in guest.tick(now) {
        if let Ok(Action::Send(reply)) = host.receive(guest_addr, &pkt.1, now) {
            guest.receive(host_addr, &reply.1, now).unwrap();
        }
    }

    let sample_frame = ChannelSession::new(host_id.id, SCOPE_ALPHA, 0, 1, default_test_profile())
        .unwrap()
        .open_frame()
        .unwrap();
    assert!(
        guest
            .send_channel_frame(host_id.id, SCOPE_ALPHA, &sample_frame, now)
            .is_err()
    );

    guest.grant_app_scope(host_id.id, SCOPE_ALPHA).unwrap();
    let (dgram, _) = guest
        .send_channel_frame(host_id.id, SCOPE_ALPHA, &sample_frame, now)
        .unwrap();
    assert!(host.receive(guest_addr, &dgram.1, now).is_err());

    host.grant_app_scope(guest_id.id, SCOPE_ALPHA).unwrap();
    let (dgram2, rev) = guest
        .send_channel_frame(host_id.id, SCOPE_ALPHA, &sample_frame, now)
        .unwrap();
    assert_eq!(rev, 0);
    let Action::Channel {
        from,
        scope,
        path_revision,
        body,
    } = host.receive(guest_addr, &dgram2.1, now).unwrap()
    else {
        panic!("expected Action::Channel");
    };
    assert_eq!(from, guest_id.id);
    assert_eq!(scope, SCOPE_ALPHA);
    assert_eq!(path_revision, 0);
    assert_eq!(body, sample_frame);

    assert!(
        guest
            .send_channel_frame(host_id.id, SCOPE_BETA, &sample_frame, now)
            .is_err()
    );
}

#[test]
fn rejects_data_before_open_open_hijack_forged_ack_and_stream_oom_dos() {
    let now = Instant::now();
    let peer_a = test_id(0xaa);
    let peer_b = test_id(0xbb);
    let client_profile = ChannelProfile {
        max_message_bytes: 2048,
        initial_credit: 32,
        max_outbound_queue: 64,
        retransmit_interval: Duration::from_millis(100),
        max_retransmits: 4,
    };
    let server_profile = ChannelProfile {
        max_message_bytes: 8192,
        initial_credit: 32,
        max_outbound_queue: 64,
        retransmit_interval: Duration::from_millis(100),
        max_retransmits: 4,
    };
    let mut client = ChannelSession::new(peer_b, SCOPE_ALPHA, 0, 5, client_profile).unwrap();
    let mut server = ChannelSession::new(peer_a, SCOPE_ALPHA, 0, 5, server_profile).unwrap();

    assert!(client.send_message(1, b"early", false, now).is_err());
    let early_data = ChannelFrame {
        version: VERSION,
        kind: FrameKind::Data,
        flags: FLAG_FIN_MESSAGE,
        channel_id: 5,
        stream_id: 1,
        seq: 1,
        ack_seq: 0,
        credit: 16,
        payload: b"early".to_vec(),
    }
    .encode()
    .unwrap();
    assert!(matches!(
        server.receive_frame(&early_data, 0, now),
        Err(Error::State)
    ));

    let open = client.open_frame().unwrap();
    let ChannelEvent::Opened { ack_frame } = server.receive_frame(&open, 0, now).unwrap() else {
        panic!("expected Opened");
    };
    assert_eq!(server.effective_max_send_message_bytes(), 2048);
    assert!(server.send_message(1, &[0u8; 3000], false, now).is_err());
    client.receive_frame(&ack_frame, 0, now).unwrap();

    assert!(matches!(
        server.receive_frame(&open, 0, now),
        Ok(ChannelEvent::Opened { .. })
    ));
    let mut rogue = ChannelSession::new(peer_b, SCOPE_ALPHA, 0, 5, client_profile).unwrap();
    let hijack_open = rogue.open_frame().unwrap();
    assert!(matches!(
        server.receive_frame(&hijack_open, 0, now),
        Err(Error::State)
    ));

    let forged_ack = ChannelFrame {
        version: VERSION,
        kind: FrameKind::Ack,
        flags: 0,
        channel_id: 5,
        stream_id: 0,
        seq: 0,
        ack_seq: 999,
        credit: u16::MAX,
        payload: 0u64.to_be_bytes().to_vec(),
    }
    .encode()
    .unwrap();
    assert!(matches!(
        client.receive_frame(&forged_ack, 0, now),
        Err(Error::Packet)
    ));

    for i in 1..=(MAX_CONCURRENT_STREAMS as u32) {
        let frag = ChannelFrame {
            version: VERSION,
            kind: FrameKind::Data,
            flags: 0,
            channel_id: 5,
            stream_id: i,
            seq: i,
            ack_seq: 0,
            credit: 32,
            payload: vec![0x42; 64],
        }
        .encode()
        .unwrap();
        server.receive_frame(&frag, 0, now).unwrap();
    }
    let overflow_stream = ChannelFrame {
        version: VERSION,
        kind: FrameKind::Data,
        flags: 0,
        channel_id: 5,
        stream_id: (MAX_CONCURRENT_STREAMS as u32) + 1,
        seq: (MAX_CONCURRENT_STREAMS as u32) + 1,
        ack_seq: 0,
        credit: 32,
        payload: vec![0x42; 64],
    }
    .encode()
    .unwrap();
    assert!(matches!(
        server.receive_frame(&overflow_stream, 0, now),
        Err(Error::Capacity)
    ));
}

#[test]
fn cancelling_a_stream_neither_stalls_nor_corrupts_the_channel() -> Result<()> {
    let now = Instant::now();
    let profile = ChannelProfile {
        initial_credit: 2,
        ..default_test_profile()
    };
    let mut ends = [
        ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, profile)?,
        ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, profile)?,
    ];
    let open = ends[0].open_frame()?;
    let mut wire = VecDeque::from([(1, open)]);
    let mut received = [Vec::new(), Vec::new()];
    let mut run = |ends: &mut [ChannelSession; 2], wire: &mut VecDeque<(usize, Vec<u8>)>| {
        while let Some((to, frame)) = wire.pop_front() {
            match ends[to].receive_frame(&frame, 0, now)? {
                ChannelEvent::Opened { ack_frame } | ChannelEvent::AckOnly { ack_frame } => {
                    wire.push_back((1 - to, ack_frame));
                }
                ChannelEvent::Messages {
                    messages,
                    ack_frame,
                } => {
                    received[to].extend(messages.into_iter().map(|m| (m.stream_id, m.payload)));
                    wire.push_back((1 - to, ack_frame));
                }
                ChannelEvent::OutboundReady { frames } => {
                    wire.extend(frames.into_iter().map(|f| (1 - to, f)));
                }
                ChannelEvent::StreamCancelled { stream_id } => assert_eq!(stream_id, 1),
                other => panic!("{other:?}"),
            }
        }
        Ok::<_, Error>(received.clone())
    };
    run(&mut ends, &mut wire)?;

    let (begun, unsent) = (vec![1; 6000], vec![2; 6000]);
    // Both sides are busy when one of them cancels.
    for from in [0, 1] {
        for (stream, body) in [(1, &begun), (1, &unsent), (2, &vec![3; 3000])] {
            let frames = ends[from].send_message(stream, body, false, now)?;
            wire.extend(frames.into_iter().map(|f| (1 - from, f)));
        }
    }
    let cancel = ends[0].cancel_stream(1)?;
    wire.push_front((1, cancel));
    let frames = ends[0].send_message(1, b"after", false, now)?;
    wire.extend(frames.into_iter().map(|f| (1, f)));
    assert_eq!(ends[0].last_sequence(), 5 + 3 + 1);

    let [answers, messages] = run(&mut ends, &mut wire)?;
    // A message that had begun arrives whole. One that had not never does.
    let expected = [
        (1, begun.clone()),
        (2, vec![3; 3000]),
        (1, b"after".to_vec()),
    ];
    assert_eq!(messages, expected);
    assert_eq!(answers, [(1, begun), (1, unsent), (2, vec![3; 3000])]);
    Ok(())
}

/// The acknowledgement of the opening is lost, and a later one arrives first.
#[test]
fn the_first_ack_that_arrives_sets_the_peer_window() -> Result<()> {
    let now = Instant::now();
    let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?;
    let small = ChannelProfile {
        initial_credit: 2,
        ..default_test_profile()
    };
    let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, small)?;
    let ChannelEvent::Opened { .. } = b.receive_frame(&a.open_frame()?, 0, now)? else {
        return Err(Error::State);
    };
    let first = a.send_message(1, b"small", true, now)?;
    let ChannelEvent::Messages { ack_frame, .. } = b.receive_frame(&first[0], 0, now)? else {
        return Err(Error::State);
    };
    a.receive_frame(&ack_frame, 0, now)?;
    // Everything arrives, two frames at a time.
    let body: Vec<u8> = (0..9000u32).map(|n| n as u8).collect();
    let mut frames = a.send_message(1, &body, true, now)?;
    loop {
        assert!(frames.len() <= 2, "{}", frames.len());
        let mut next = Vec::new();
        for frame in frames {
            match b.receive_frame(&frame, 0, now)? {
                ChannelEvent::AckOnly { ack_frame } => {
                    let ChannelEvent::OutboundReady { frames } =
                        a.receive_frame(&ack_frame, 0, now)?
                    else {
                        return Err(Error::State);
                    };
                    next.extend(frames);
                }
                ChannelEvent::Messages { messages, .. } => {
                    assert_eq!(messages[0].payload, body);
                    return Ok(());
                }
                event => panic!("{event:?}"),
            }
        }
        frames = next;
    }
}

/// The opener does not know the limit of the other side. What it sends beyond it
/// must never arrive in part.
#[test]
fn a_message_over_the_limit_ends_the_session_on_both_sides() -> Result<()> {
    let now = Instant::now();
    let profile = |max_message_bytes| ChannelProfile {
        max_message_bytes,
        ..default_test_profile()
    };
    for (size, fits) in [(2048, true), (2049, false), (6000, false)] {
        let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, profile(8192))?;
        let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, profile(2048))?;
        let ChannelEvent::Opened { ack_frame } = b.receive_frame(&a.open_frame()?, 0, now)? else {
            return Err(Error::State);
        };
        a.receive_frame(&ack_frame, 0, now)?;
        let mut arrived = 0;
        for frame in a.send_message(1, &vec![7; size], true, now)? {
            if let Ok(ChannelEvent::Messages { messages, .. }) = b.receive_frame(&frame, 0, now) {
                assert_eq!(messages[0].payload.len(), size);
                arrived += messages.len();
            }
        }
        assert_eq!((arrived == 1, b.is_active()), (fits, fits), "{size} bytes");
        if fits {
            continue;
        }
        let error = b.error_frame(1, "too long")?;
        let ChannelEvent::RemoteError { code: 1, detail } = a.receive_frame(&error, 0, now)? else {
            return Err(Error::State);
        };
        assert_eq!(detail, "too long");
        assert!(!a.is_active());
    }
    Ok(())
}

/// More unfinished messages than the memory for them allows. A session that went
/// on would lack a part of one of them.
#[test]
fn too_many_unfinished_messages_end_the_session() -> Result<()> {
    let now = Instant::now();
    let small = ChannelProfile {
        max_message_bytes: 2048,
        ..default_test_profile()
    };
    let mut a = ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile())?;
    let mut b = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, small)?;
    b.receive_frame(&a.open_frame()?, 0, now)?;
    let begin = |n: u32| {
        ChannelFrame {
            version: VERSION,
            kind: FrameKind::Data,
            flags: 0,
            channel_id: 7,
            stream_id: n,
            seq: n,
            ack_seq: 0,
            credit: 0,
            payload: vec![n as u8; MAX_FRAME_PAYLOAD],
        }
        .encode()
    };
    for n in 1..=3 {
        b.receive_frame(&begin(n)?, 0, now)?;
    }
    assert!(matches!(
        b.receive_frame(&begin(4)?, 0, now),
        Err(Error::Capacity)
    ));
    assert!(!b.is_active());
    assert!(b.receive_frame(&begin(5)?, 0, now).is_err());
    // A frame beyond the window is refused before it changes anything.
    let mut c = ChannelSession::new(test_id(2), SCOPE_ALPHA, 0, 7, small)?;
    c.receive_frame(&a.open_frame()?, 0, now)?;
    assert!(c.receive_frame(&begin(100)?, 0, now).is_err());
    assert!(c.is_active());
    Ok(())
}

#[test]
fn frame_buffers_survive_burst_boundaries_then_retire() {
    let mut sender =
        ChannelSession::new(test_id(1), SCOPE_ALPHA, 0, 7, default_test_profile()).unwrap();
    let now = Instant::now();
    sender.opened = true;
    let mut out = Vec::new();
    let mut address = None;
    for ms in [0, 900] {
        let t = now + Duration::from_millis(ms);
        let batch = sender.send_message(1, b"tiny", false, t).unwrap();
        assert_eq!(batch.len(), 1);
        assert!(sender.spare.capacity() < SPARE);
        sender
            .handle_ack(sender.next_send_seq - 1, 32, &[], t, &mut out)
            .unwrap();
        sender.poll_retransmit_seqs(t, &mut out).unwrap();
        let ptr = sender.spare[0].as_ptr();
        assert_eq!(*address.get_or_insert(ptr), ptr);
    }
    sender
        .poll_retransmit_seqs(now + Duration::from_secs(1), &mut out)
        .unwrap();
    assert_eq!(sender.spare.len(), 1);
    sender
        .poll_retransmit_seqs(now + Duration::from_secs(2), &mut out)
        .unwrap();
    assert_eq!(sender.spare.capacity(), 0);
}

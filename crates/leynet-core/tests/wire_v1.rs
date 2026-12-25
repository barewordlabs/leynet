//! Frozen wire bytes from v1, independent of today's encoder constants.
use leynet_core::{
    mesh,
    rendezvous::{JOIN_MAGIC, Registration},
    stream_carrier::{encode_stream_record, read_stream_record},
};

#[test]
fn fixed_v1_registration_join_mesh_and_carrier() {
    let mut reg=hex::decode("4c4e52310101000201020304050607083132000000000000000000000000000000000000000000000000000000000000").unwrap();
    let registration = Registration::decode(&reg).unwrap();
    assert_eq!(registration.purpose, 2);
    assert_eq!(registration.encode().unwrap().as_slice(), reg);
    reg[4] = 2;
    assert!(Registration::decode(&reg).is_err());
    reg[4] = 1;
    reg[47] = 1;
    assert!(Registration::decode(&reg).is_err());
    assert_eq!(JOIN_MAGIC, b"LNJ1");
    let mut bytes=hex::decode("4c4e463100354c4e4d3101010101010101010202020202020202030303030303030300000000000000010200000000000000000000000000000000").unwrap();
    let mut record = read_stream_record(&mut &bytes[..]).unwrap();
    assert!(mesh::framed(&record));
    assert_eq!(encode_stream_record(&record).unwrap(), bytes);
    record[36] = 3;
    assert!(!mesh::framed(&record));
    bytes[3] = b'2';
    assert!(read_stream_record(&mut &bytes[..]).is_err());
}

#[cfg(feature = "channel")]
#[test]
fn channel_reserved_flags_and_versions() {
    use leynet_core::channel::ChannelFrame;
    let mut wire = hex::decode("4c4e43310102000300000001000000020000000300000004000561").unwrap();
    let frame = ChannelFrame::decode(&wire).unwrap();
    assert_eq!(frame.encode().unwrap(), wire);
    wire[6] = 0x80;
    assert!(ChannelFrame::decode(&wire).is_err());
    wire[6] = 0;
    wire[4] = 2;
    assert!(ChannelFrame::decode(&wire).is_err());
}

#[cfg(feature = "psk-rpc")]
#[test]
fn rpc_envelope_kinds_are_closed() {
    let mut rpc =
        hex::decode("4c4e533101010101010101010200000000000000000000000000000000").unwrap();
    assert_eq!(leynet_core::psk_rpc::parse(&rpc).unwrap().1, 2);
    rpc[12] = 4;
    assert!(leynet_core::psk_rpc::parse(&rpc).is_err());
}

#[cfg(feature = "channel")]
#[test]
fn routed_datagrams_have_a_bounded_big_endian_body() {
    use leynet_core::channel::routed::{Datagram, Packet};
    let mut wire = hex::decode(concat!(
        "4c4e4531",
        "000102030405060708090a0b0c0d0e0f",
        "0100000000000000",
        "0000000000000002",
        "4c4e4431",
        "0000000000000102",
        "0000000000000304",
        "cafe"
    ))
    .unwrap();
    let packet = Packet::decode(&wire).unwrap();
    assert!(packet.datagram());
    let data = Datagram::decode(&wire[36..]).unwrap();
    assert_eq!(data.sequence, 258);
    assert_eq!(data.expires_ms, 772);
    assert_eq!(data.payload, [0xca, 0xfe]);
    assert_eq!(data.encode().unwrap(), wire[36..]);
    for len in 40..56 {
        assert!(Packet::decode(&wire[..len]).is_err());
    }
    wire.resize(56 + 1200, 0);
    assert!(Packet::decode(&wire).is_ok());
    wire.push(0);
    assert!(Packet::decode(&wire).is_err());
    wire.truncate(56);
    wire[40..48].fill(0);
    assert!(Packet::decode(&wire).is_err());
    wire[47] = 1;
    wire[28..36].fill(0);
    assert!(Packet::decode(&wire).is_err());
}

#[cfg(feature = "channel")]
#[test]
fn a_name_has_a_fixed_scope_and_route() {
    use leynet_core::channel::named::{Binding, ChannelKind};
    for (kind, name, stream, scope, route) in [
        (
            ChannelKind::Messages,
            "documents",
            None,
            244,
            "f42221cb5970941511e1955a946f08d2",
        ),
        (
            ChannelKind::Stream,
            "documents",
            Some(1),
            207,
            "cfceaf10616ec43670962e1bf596d635",
        ),
        (
            ChannelKind::File,
            "archive",
            None,
            87,
            "5787677bc9685658fa0e5bbc64dcddf5",
        ),
        (
            ChannelKind::Latest,
            "cursor",
            None,
            131,
            "830ce785de56f3b32699c26eb8a3445d",
        ),
        (
            ChannelKind::Rpc,
            "history",
            None,
            213,
            "d540b0c1ea8faba5d4943807d8037ad2",
        ),
        // Zero is no scope, so it becomes one. The route stays as it is.
        (
            ChannelKind::Messages,
            "139",
            None,
            1,
            "0058d3acf96b3d8390ba050fc533e3cd",
        ),
    ] {
        let binding = Binding::new(kind, name, stream).unwrap();
        assert_eq!(binding.scope().wire_tag(), scope, "{name}");
        assert_eq!(hex::encode(binding.route()), route, "{name}");
    }
}

#[cfg(feature = "channel")]
#[test]
fn a_named_channel_starts_with_fixed_records() {
    use leynet_core::channel::named::{Binding, Channel, ChannelKind, Output, Step};
    use leynet_core::channel::{ChannelFrame, FrameKind, routed::MAX_ENCODED_PACKET};
    use leynet_core::identity::Id;
    use std::time::Instant;

    let now = Instant::now();
    let ids = [Id::from_bytes([1; 8]), Id::from_bytes([2; 8])];
    let binding = Binding::new(ChannelKind::Messages, "documents", None).unwrap();
    let end = |at: usize| Channel::new(ids[at], ids[1 - at], 0, binding.clone(), 64, false);
    let mut ends = [end(0).unwrap(), end(1).unwrap()];
    let mut out = Output::default();

    // Hello, its answer and the confirmation, each with the route in front.
    let hello = ends[0].probe(now).unwrap();
    assert_eq!(hello.len(), 36);
    assert_eq!(
        hello[..20],
        hex::decode("4c4e4531f42221cb5970941511e1955a946f08d2").unwrap()
    );
    assert!(hello[20..28] != [0; 8] && hello[28..] == [0; 8]);
    let mut packet = hello.clone();
    for (to, length) in [(1, 36), (0, 37), (1, 37)] {
        let step = ends[to].receive(&packet, 0, now, || Ok(0), 16, &mut out);
        let (Step::Reply(reply) | Step::Paired(reply)) = step.unwrap() else {
            panic!("no answer to {packet:?}");
        };
        assert_eq!(reply.len(), length);
        assert_eq!(reply[..20], hello[..20]);
        packet = reply;
    }
    assert_eq!(packet[36..], [1]);
    // Each side names the other's open.
    assert_eq!(packet[28..36], hello[20..28]);

    // Only the lower ID opens the session.
    assert!(ends[1].tick(now, &mut out).unwrap().is_none());
    let open = ends[0].tick(now, &mut out).unwrap().unwrap();
    let frame = ChannelFrame::decode(&open[36..]).unwrap();
    assert_eq!((frame.kind, frame.payload.len()), (FrameKind::Open, 23));
    assert_eq!(frame.payload[16..], [244, 0, 1, 0, 0, 0, 64]);

    // The first message of both sides is the binding.
    let mut buffer = [0; MAX_ENCODED_PACKET];
    let mut packet = open;
    for from in [1, 0] {
        ends[from]
            .receive(&packet, 0, now, || Ok(0), 16, &mut out)
            .unwrap();
        assert_eq!(out.frames.len(), 1);
        let (sequence, _) = out.frames[0];
        let length = ends[from]
            .transmit_into(sequence, now, &mut buffer)
            .unwrap()
            .unwrap();
        let first = ChannelFrame::decode(&buffer[36..length]).unwrap();
        assert_eq!((first.kind, first.flags), (FrameKind::Data, 1));
        assert_eq!((first.stream_id, first.seq), (u32::MAX, 1));
        assert_eq!(first.payload, b"LNB1\0documents");
        packet = buffer[..length].to_vec();
    }
}

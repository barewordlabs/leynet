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

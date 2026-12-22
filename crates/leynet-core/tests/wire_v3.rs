//! Fixed revision 3 datagram bytes, independent of encoder constants.
#![cfg(feature = "channel")]

use leynet_core::channel::routed::{Datagram, Packet};

#[test]
fn routed_datagrams_have_a_bounded_big_endian_body() {
    let mut wire = hex::decode(concat!(
        "4c4e4332",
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

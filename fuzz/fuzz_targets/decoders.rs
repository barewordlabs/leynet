//! Every decoder that reads bytes from strangers. Whatever is accepted must
//! encode back to the same bytes, so no two peers can read a frame differently.
#![no_main]
use leynet_core::{
    channel::{ChannelFrame, routed},
    identity, psk_rpc,
    rendezvous::{Registration, SelectorPolicy},
    stream_carrier::{StreamRecordCodec, encode_stream_record},
    stun,
};
use libfuzzer_sys::fuzz_target;
use std::time::Instant;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(frame) = ChannelFrame::decode(bytes) {
        assert_eq!(frame.encode().expect("a decoded frame is valid"), bytes);
    }
    let _ = routed::Packet::decode(bytes);
    if let Ok(datagram) = routed::Datagram::decode(bytes) {
        assert_eq!(datagram.encode().expect("a decoded datagram is valid"), bytes);
    }
    if let Ok(registration) = Registration::decode(bytes) {
        let encoded = registration.encode().expect("a decoded registration is valid");
        assert_eq!(encoded.as_slice(), bytes);
    }
    if let Ok((registration, pass)) = Registration::decode_with(bytes) {
        let encoded = registration.encode_with(pass.as_ref()).expect("both are valid");
        assert_eq!(encoded.as_slice(), bytes);
    }
    let _ = psk_rpc::parse(bytes);
    if let Some((nonce, reply)) = bytes.split_first_chunk() {
        let _ = stun::parse_xor_mapped_ipv4(reply, *nonce);
    }
    if let Some((policy, _)) = bytes.split_first_chunk() {
        let _ = SelectorPolicy::decode_bytes(*policy);
    }
    leynet_host::host::portmap::fuzz_parsers(bytes);
    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = identity::parse_contact_card(text);
        let _ = identity::Id::parse(text);
        let _ = leynet_core::rendezvous::validate_endpoint(text);
    }
    // The same stream must yield the same records however it is split.
    let now = Instant::now();
    let read = |size: usize| {
        let mut carrier = StreamRecordCodec::new(1, 1, now);
        let mut records = Vec::<Vec<u8>>::new();
        for chunk in bytes.chunks(size) {
            let mut left = chunk;
            while !left.is_empty() {
                match carrier.push_bytes(left, now) {
                    Ok(0) | Err(_) => return (records, false),
                    Ok(n) => left = &left[n..],
                }
                records.extend(std::iter::from_fn(|| carrier.pop_inbound()));
            }
        }
        (records, true)
    };
    let (whole, valid) = read(bytes.len().max(1));
    let (split, also) = read(1);
    assert_eq!(valid, also);
    if valid {
        assert_eq!(whole, split);
    }
    let mut again = Vec::new();
    for record in &split {
        again.extend(encode_stream_record(record).expect("a decoded record is valid"));
    }
    assert!(bytes.starts_with(&again));
});

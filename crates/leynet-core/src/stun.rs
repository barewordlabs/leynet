//! Pure sans-I/O RFC 8489 STUN Binding codec shared by desktop, mobile, and
//! embedded peers. No default STUN hostname is hardcoded here.

use std::net::Ipv4Addr;

pub const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

/// Build a 20-byte RFC 8489 Binding Request correlated by `nonce`.
pub fn binding_request(nonce: [u8; 12]) -> [u8; 20] {
    let mut data = [0u8; 20];
    data[1] = 1;
    data[4..8].copy_from_slice(&COOKIE);
    data[8..].copy_from_slice(&nonce);
    data
}

/// Parse a bounded IPv4 `XOR-MAPPED-ADDRESS` (4-byte IP + 2-byte big-endian
/// port) from a STUN Binding Success Response matching `nonce`.
pub fn parse_xor_mapped_ipv4(data: &[u8], nonce: [u8; 12]) -> Option<[u8; 6]> {
    if data.len() < 20
        || data[..2] != [1, 1]
        || data[4..8] != COOKIE
        || data[8..20] != nonce
        || usize::from(u16::from_be_bytes([data[2], data[3]])) != data.len() - 20
    {
        return None;
    }
    let mut rest = &data[20..];
    let mut found = None;
    while !rest.is_empty() {
        let header = rest.get(..4)?;
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let value = rest.get(4..4 + len)?;
        rest = rest.get(4 + len.next_multiple_of(4)..)?;
        if header[..2] == [0, 0x20] {
            if value.len() != 8 || value[..2] != [0, 1] || found.is_some() {
                return None;
            }
            let mut endpoint = [0u8; 6];
            for i in 0..4 {
                endpoint[i] = value[i + 4] ^ COOKIE[i];
            }
            endpoint[4] = value[2] ^ COOKIE[0];
            endpoint[5] = value[3] ^ COOKIE[1];
            found = Some(endpoint);
        }
    }
    found
}

/// Encode a 6-byte IPv4 + big-endian UDP port hint for `Mesh::set_udp_hints`.
pub fn encode_ipv4_hint(ip: Ipv4Addr, port: u16) -> [u8; 6] {
    let mut out = [0u8; 6];
    out[..4].copy_from_slice(&ip.octets());
    out[4..].copy_from_slice(&port.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_response_is_correlated_and_bounded() {
        let mut answer = binding_request([11; 12]).to_vec();
        answer[0] = 1;
        answer[3] = 20;
        answer.extend([
            0x80,
            0x22,
            0,
            1,
            1,
            0,
            0,
            0,
            0,
            0x20,
            0,
            8,
            0,
            1,
            0x21 ^ 12,
            0x12 ^ 9,
            0x21 ^ 1,
            0x12 ^ 2,
            0xa4 ^ 3,
            0x42 ^ 4,
        ]);
        assert_eq!(
            parse_xor_mapped_ipv4(&answer, [11; 12]),
            Some([1, 2, 3, 4, 12, 9])
        );
        assert!(parse_xor_mapped_ipv4(&answer, [10; 12]).is_none());
        for end in 0..answer.len() {
            assert!(parse_xor_mapped_ipv4(&answer[..end], [11; 12]).is_none());
        }
        answer[23] = 252;
        assert!(parse_xor_mapped_ipv4(&answer, [11; 12]).is_none());
    }

    #[test]
    fn encodes_ipv4_hint_big_endian() {
        assert_eq!(
            encode_ipv4_hint(Ipv4Addr::new(192, 168, 1, 42), 48772),
            [192, 168, 1, 42, 0xbe, 0x84]
        );
    }
}

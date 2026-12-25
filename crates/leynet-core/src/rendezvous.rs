//! Pure sans-I/O framing and endpoint validation for the `/v1/meet` binary
//! WebSocket switch (`LNR1`) and short-code enrollment (`LNJ1`).
//!
//! Supports isolated multi-app pools via an explicit 8-byte `app_domain` and
//! caller-defined selector policies without baking application logic into the
//! switch.

use std::net::{IpAddr, SocketAddr};

use crate::join::CODE;
use crate::mesh::validate_endpoint as validate_socket_endpoint;
use crate::{Error, Result};

/// Exact WebSocket upgrade path on meeting-point switches.
pub const PATH: &str = "/v1/meet";
/// 4-byte `LNR1` registration magic.
pub const MAGIC: &[u8; 4] = crate::compat::Protocol::Rendezvous.magic();
/// Current `LNR1` wire version.
pub const VERSION: u8 = 1;
/// 4-byte `LNJ1` short-code exchange opening magic.
pub const JOIN_MAGIC: &[u8; 4] = crate::compat::Protocol::Join.magic();

/// Registration kinds.
pub const KIND_DATA: u8 = 0;
pub const KIND_RENDEZVOUS: u8 = 1;

/// Registration roles.
pub const ROLE_JOINER: u8 = 0;
pub const ROLE_OFFERER: u8 = 1;
pub const ROLE_RESERVE: u8 = 2;

/// Fixed byte length of an `LNR1` registration message (`4+1+1+1+1+8+32`).
pub const REGISTRATION_LEN: usize = 48;

/// On a matched data leg, the switch sends a message of this length straight back.
/// Every `LNM1` frame is longer.
pub const ECHO_LEN: usize = 8;

/// Optional parity constraint on the second ASCII selector digit during
/// `ROLE_RESERVE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum SelectorParity {
    #[default]
    Any = 0,
    Odd = 1,
    Even = 2,
}

impl SelectorParity {
    pub const fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::Any),
            1 => Ok(Self::Odd),
            2 => Ok(Self::Even),
            _ => Err(Error::Packet),
        }
    }
}

/// Caller-specified bounds for the 2-digit public room selector reserved by a
/// switch during `ROLE_RESERVE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectorPolicy {
    /// Minimum first ASCII digit (`b'0'..=b'9'`).
    pub min_tens: u8,
    /// Maximum first ASCII digit (`b'0'..=b'9'`, `>= min_tens`).
    pub max_tens: u8,
    /// Allowed parity of the second ASCII digit.
    pub parity: SelectorParity,
}

impl Default for SelectorPolicy {
    fn default() -> Self {
        Self::unrestricted()
    }
}

impl SelectorPolicy {
    pub const fn unrestricted() -> Self {
        Self {
            min_tens: b'0',
            max_tens: b'9',
            parity: SelectorParity::Any,
        }
    }

    pub const fn new(min_tens: u8, max_tens: u8, parity: SelectorParity) -> Result<Self> {
        if !min_tens.is_ascii_digit() || !max_tens.is_ascii_digit() || min_tens > max_tens {
            return Err(Error::Configuration);
        }
        Ok(Self {
            min_tens,
            max_tens,
            parity,
        })
    }

    pub const fn matches(self, a: u8, b: u8) -> bool {
        if !a.is_ascii_digit() || !b.is_ascii_digit() {
            return false;
        }
        if a < self.min_tens || a > self.max_tens {
            return false;
        }
        match self.parity {
            SelectorParity::Any => true,
            SelectorParity::Odd => (b - b'0') % 2 == 1,
            SelectorParity::Even => (b - b'0').is_multiple_of(2),
        }
    }

    pub const fn encode_bytes(self) -> [u8; 3] {
        [self.min_tens, self.max_tens, self.parity as u8]
    }

    pub fn decode_bytes(raw: [u8; 3]) -> Result<Self> {
        let min_tens = if raw[0] == 0 { b'0' } else { raw[0] };
        let max_tens = if raw[1] == 0 { b'9' } else { raw[1] };
        let parity = SelectorParity::from_u8(raw[2])?;
        if !min_tens.is_ascii_digit() || !max_tens.is_ascii_digit() || min_tens > max_tens {
            return Err(Error::Packet);
        }
        Ok(Self {
            min_tens,
            max_tens,
            parity,
        })
    }
}

/// Decoded 48-byte `LNR1` registration frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registration {
    pub kind: u8,
    pub role: u8,
    pub purpose: u8,
    pub app_domain: [u8; 8],
    pub room: [u8; 32],
}

impl Registration {
    pub fn validate(&self) -> Result<()> {
        match self.kind {
            KIND_DATA => {
                if self.purpose != 0 || self.role > ROLE_OFFERER || self.room == [0u8; 32] {
                    return Err(Error::Packet);
                }
            }
            KIND_RENDEZVOUS => {
                if self.role > ROLE_RESERVE {
                    return Err(Error::Packet);
                }
                if !self.room[0].is_ascii_digit() || !self.room[1].is_ascii_digit() {
                    return Err(Error::Packet);
                }
                if self.role == ROLE_RESERVE {
                    let policy =
                        SelectorPolicy::decode_bytes([self.room[2], self.room[3], self.room[4]])?;
                    if !policy.matches(self.room[0], self.room[1]) {
                        return Err(Error::Packet);
                    }
                    if self.room[5..].iter().any(|&b| b != 0) {
                        return Err(Error::Packet);
                    }
                } else if self.room[2..].iter().any(|&b| b != 0) {
                    return Err(Error::Packet);
                }
            }
            _ => return Err(Error::Packet),
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; REGISTRATION_LEN]> {
        self.validate()?;
        let mut out = [0u8; REGISTRATION_LEN];
        out[..4].copy_from_slice(MAGIC);
        out[4] = VERSION;
        out[5] = self.kind;
        out[6] = self.role;
        out[7] = self.purpose;
        out[8..16].copy_from_slice(&self.app_domain);
        out[16..48].copy_from_slice(&self.room);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REGISTRATION_LEN || &bytes[..4] != MAGIC || bytes[4] != VERSION {
            return Err(Error::Packet);
        }
        let mut app_domain = [0u8; 8];
        app_domain.copy_from_slice(&bytes[8..16]);
        let mut room = [0u8; 32];
        room.copy_from_slice(&bytes[16..48]);
        let reg = Self {
            kind: bytes[5],
            role: bytes[6],
            purpose: bytes[7],
            app_domain,
            room,
        };
        reg.validate()?;
        Ok(reg)
    }

    pub fn selector_policy(&self) -> Result<SelectorPolicy> {
        if self.kind != KIND_RENDEZVOUS || self.role != ROLE_RESERVE {
            return Err(Error::Packet);
        }
        SelectorPolicy::decode_bytes([self.room[2], self.room[3], self.room[4]])
    }
}

/// Validate a meeting-point endpoint (`hostname` for `wss://:443`, or private
/// IPv4 / loopback `ip:port` for local `ws://` listeners).
pub fn validate_endpoint(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 255
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
    {
        return Err(Error::Meeting);
    }
    if let Ok(addr) = value.parse::<SocketAddr>() {
        validate_socket_endpoint(addr)?;
        if !addr.ip().is_loopback()
            && !matches!(addr.ip(), IpAddr::V4(ip) if ip.is_private() || ip.is_link_local())
        {
            return Err(Error::Meeting);
        }
    } else if !value.contains('.')
        || value.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || value.parse::<IpAddr>().is_ok()
    {
        return Err(Error::Meeting);
    }
    Ok(())
}

/// Build the 32-byte rendezvous room payload for fixed offer/join registrations.
/// Only the first two ASCII digits cross the registration boundary.
pub fn join_room(code: &[u8; CODE]) -> Result<[u8; 32]> {
    if !code[0].is_ascii_digit() || !code[1].is_ascii_digit() {
        return Err(Error::Configuration);
    }
    let mut room = [0u8; 32];
    room[..2].copy_from_slice(&code[..2]);
    Ok(room)
}

/// Build the 32-byte rendezvous room payload for `ROLE_RESERVE`, encoding the
/// preferred initial selector digits and optional caller [`SelectorPolicy`].
pub fn reserve_room(code: &[u8; CODE], policy: SelectorPolicy) -> Result<[u8; 32]> {
    if !policy.matches(code[0], code[1]) {
        return Err(Error::Configuration);
    }
    let mut room = [0u8; 32];
    room[..2].copy_from_slice(&code[..2]);
    room[2..5].copy_from_slice(&policy.encode_bytes());
    Ok(room)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation_allows_hostnames_and_private_sockets_only() {
        assert!(validate_endpoint("meet.example.org").is_ok());
        assert!(validate_endpoint("127.0.0.1:48774").is_ok());
        assert!(validate_endpoint("192.168.1.10:48774").is_ok());
        assert!(validate_endpoint("10.0.0.5:48774").is_ok());
        assert!(validate_endpoint("203.0.113.10:48774").is_err());
        assert!(validate_endpoint("203.0.113.10").is_err());
        assert!(validate_endpoint("").is_err());
        assert!(validate_endpoint("https://meet.example.org").is_err());
    }

    #[test]
    fn registration_roundtrip_and_selector_policy_enforcement() {
        let domain = [0x12; 8];
        let policy = SelectorPolicy::new(b'0', b'4', SelectorParity::Odd).unwrap();
        let room = reserve_room(b"27981234", policy).unwrap();
        assert_eq!(&room[..2], b"27");
        assert!(room[5..].iter().all(|&b| b == 0));

        let reg = Registration {
            kind: KIND_RENDEZVOUS,
            role: ROLE_RESERVE,
            purpose: 7,
            app_domain: domain,
            room,
        };
        let encoded = reg.encode().unwrap();
        assert_eq!(&encoded[..4], b"LNR1");
        let decoded = Registration::decode(&encoded).unwrap();
        assert_eq!(decoded, reg);
        assert_eq!(decoded.selector_policy().unwrap(), policy);

        // Even second digit rejected under Odd policy.
        assert!(reserve_room(b"28981234", policy).is_err());
        // Non-zero purpose rejected for KIND_DATA.
        assert!(
            Registration {
                kind: KIND_DATA,
                role: ROLE_OFFERER,
                purpose: 1,
                app_domain: domain,
                room: [0xab; 32],
            }
            .encode()
            .is_err()
        );
        // All-zero room rejected for KIND_DATA.
        assert!(
            Registration {
                kind: KIND_DATA,
                role: ROLE_OFFERER,
                purpose: 0,
                app_domain: domain,
                room: [0u8; 32],
            }
            .encode()
            .is_err()
        );
        // Trailing nonzero bytes rejected on fixed rendezvous join.
        let mut bad_join = join_room(b"47981234").unwrap();
        bad_join[5] = 1;
        assert!(
            Registration {
                kind: KIND_RENDEZVOUS,
                role: ROLE_JOINER,
                purpose: 2,
                app_domain: domain,
                room: bad_join,
            }
            .encode()
            .is_err()
        );
    }
}

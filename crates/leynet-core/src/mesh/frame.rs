//! Point-to-point IP and switched Ethernet validation against a configurable
//! [`AddressPlan`]. Only the peer owning a virtual address may source it.

use std::net::Ipv4Addr;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::config::AddressPlan;
use crate::identity::Id;

pub const MTU: usize = 1280;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Layer {
    Ethernet,
    Ip,
}

impl Layer {
    pub(super) fn permits(self, plan: &AddressPlan, data: &[u8], source: Id, dest: Id) -> bool {
        match self {
            Self::Ip => ip(plan, data, source, dest, MTU),
            Self::Ethernet => {
                let src_mac = plan.mac_of(source);
                let dst_mac = plan.mac_of(dest);
                if !(14..=1518).contains(&data.len())
                    || data[6..12] != src_mac
                    || (data[..6] != dst_mac && data[0] & 1 == 0)
                {
                    return false;
                }
                match &data[12..14] {
                    [8, 0] if data.len() >= 34 && data[14] >> 4 == 4 => {
                        let len = usize::from(u16::from_be_bytes([data[16], data[17]]));
                        return data
                            .get(14..14 + len)
                            .is_some_and(|payload| ip(plan, payload, source, dest, 1500));
                    }
                    [0x86, 0xdd] if data.len() >= 54 && data[14] >> 4 == 6 => {
                        let len = 40 + usize::from(u16::from_be_bytes([data[18], data[19]]));
                        return data
                            .get(14..14 + len)
                            .is_some_and(|payload| ip(plan, payload, source, dest, 1500));
                    }
                    // Reject untrusted/truncated IP frames and all tagged VLAN encapsulation.
                    [8, 0] | [0x86, 0xdd] | [0x81, 0] | [0x88, 0xa8] => return false,
                    _ => {}
                }
                // ARP carries sender MAC and IPv4 inside the frame.
                if data[12..14] == [8, 6] {
                    let src_v4 = plan.ipv4_of(source).octets();
                    return data.len() >= 42
                        && data[14..20] == [0, 1, 8, 0, 6, 4]
                        && data[22..28] == src_mac
                        && (data[28..32] == src_v4 || data[28..32] == [0; 4]);
                }
                true
            }
        }
    }
}

fn ip(plan: &AddressPlan, data: &[u8], source: Id, dest: Id, limit: usize) -> bool {
    if data.len() < 20 || data.len() > limit {
        return false;
    }
    match data[0] >> 4 {
        4 => {
            let header = usize::from(data[0] & 15) * 4;
            let to = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
            (20..=data.len()).contains(&header)
                && u16::from_be_bytes([data[2], data[3]]) as usize == data.len()
                && data[12..16] == plan.ipv4_of(source).octets()
                && (to == plan.ipv4_of(dest)
                    || to.is_multicast()
                    || to.is_broadcast()
                    || to == plan.ipv4_broadcast())
        }
        6 if data.len() >= 40 => {
            40 + u16::from_be_bytes([data[4], data[5]]) as usize == data.len()
                && data[8..24] == plan.ipv6_of(source).octets()
                && (data[24..40] == plan.ipv6_of(dest).octets() || data[24] == 0xff)
        }
        _ => false,
    }
}

//! Managed direct-UDP candidate negotiation (`PATHS`, tag `10`).
//!
//! A peer offers one IPv4 and one IPv6 candidate. Both are filtered strictly
//! against the active [`AddressPlan`] and reserved ranges, and only a Noise
//! handshake may go to an unconfirmed candidate. The same handshake frame goes
//! to both, and the first answer decides.

use crate::Instant;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::{Action, Datagram, Mesh};
use crate::config::AddressPlan;
use crate::identity::Id;
use crate::{Error, Result};

pub(super) const PATHS: u8 = 10;

fn candidate(plan: &AddressPlan, bytes: &[u8], lan: bool) -> Option<SocketAddr> {
    let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
    let port = u16::from_be_bytes([bytes[4], bytes[5]]);
    let [a, b, c, d] = ip.octets();
    if port < 1024
        || a == 0
        || a >= 224
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || ip.is_private() != lan
        || plan.is_excluded_ipv4(ip)
        || (lan && (d == 0 || d == 255))
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || [a, b, c] == [192, 0, 0]
    {
        return None;
    }
    Some(SocketAddr::from((ip, port)))
}

/// IPv6 length of a hint: address and big-endian port, zero when absent.
const IPV6: usize = 18;

/// Only global unicast addresses that can really be routed.
fn candidate_ipv6(bytes: &[u8; IPV6]) -> Option<SocketAddr> {
    let (ip, port) = bytes.split_first_chunk::<16>()?;
    let ip = Ipv6Addr::from(*ip);
    let port = u16::from_be_bytes(port.try_into().ok()?);
    let [a, b, ..] = ip.segments();
    let global = a & 0xe000 == 0x2000;
    // Documentation, benchmarking, ORCHID and Teredo ranges, and 6to4.
    let reserved =
        a == 0x2001 && (b < 0x200 || b == 0xdb8) || a == 0x2002 || a == 0x3fff && b < 0x1000;
    (global && !reserved && port >= 1024).then(|| SocketAddr::from((ip, port)))
}

fn choose(plan: &AddressPlan, local: &[u8; 12], remote: &[u8; 12]) -> Option<SocketAddr> {
    let public = candidate(plan, &remote[6..], false);
    let different_nat = public
        .zip(candidate(plan, &local[6..], false))
        .is_some_and(|(a, b)| a.ip() != b.ip());
    if !different_nat
        && local[..3] == remote[..3]
        && let Some(addr) = candidate(plan, &remote[..6], true)
    {
        return Some(addr);
    }
    public
}

impl Mesh {
    /// Publish local and STUN-observed IPv4 UDP hints (`local[6] || public[6]`)
    /// for managed direct-path upgrades.
    pub fn set_udp_hints(&mut self, hints: [u8; 12]) {
        if self.hints == hints {
            return;
        }
        if self.hints[..6] != hints[..6] {
            self.path_epoch = u64::from_be_bytes(self.path_epoch)
                .wrapping_add(1)
                .to_be_bytes();
            for entry in self.peers.values_mut() {
                entry.renew_shortcut();
                entry.learned = None;
                entry.candidate = None;
                entry.candidate_ipv6 = None;
            }
        }
        self.hints = hints;
        self.next_hints = None;
    }

    /// Publish this node's global IPv6 UDP address, or withdraw it. Privacy
    /// addresses change, which moves an open path instead of ending it.
    pub fn set_udp_ipv6_hint(&mut self, address: Option<(Ipv6Addr, u16)>) {
        let mut hint = [0; IPV6];
        if let Some((ip, port)) = address {
            hint[..16].copy_from_slice(&ip.octets());
            hint[16..].copy_from_slice(&port.to_be_bytes());
            if candidate_ipv6(&hint).is_none() {
                hint = [0; IPV6];
            }
        }
        if self.hint_ipv6 != hint {
            self.hint_ipv6 = hint;
            self.next_hints = None;
        }
    }

    pub(super) fn announce_hints(&mut self, now: Instant, output: &mut Vec<Datagram>) {
        if self.hints == [0; 12] && self.hint_ipv6 == [0; IPV6]
            || self.next_hints.is_some_and(|t| t > now)
        {
            return;
        }
        let seeking = self
            .peers
            .values()
            .any(|entry| !entry.dormant && !entry.use_direct(now));
        self.next_hints = Some(now + Duration::from_secs(if seeking { 2 } else { 10 }));
        for id in self.peers.keys().copied().collect::<Vec<_>>() {
            let Some(entry) = self.peers.get_mut(&id) else {
                continue;
            };
            if !entry.link.live(now) || !entry.link.permits(PATHS, now) {
                continue;
            }
            let mut payload = [PATHS; 21 + IPV6];
            payload[1..9].copy_from_slice(&self.path_epoch);
            payload[9..21].copy_from_slice(&self.hints);
            payload[21..].copy_from_slice(&self.hint_ipv6);
            if let Ok(bytes) = entry.link.seal(self.identity.id, id, &payload, now)
                && let Ok(d) = self.wrap(id, bytes, None, now)
            {
                output.push(d);
            }
        }
    }

    pub(super) fn learn_hints(
        &mut self,
        from: Id,
        bytes: &[u8],
        order: ([u8; 8], u64),
        now: Instant,
    ) -> Result<Action> {
        let (epoch, bytes) = bytes.split_first_chunk::<8>().ok_or(Error::Packet)?;
        let (hints, ipv6) = bytes.split_first_chunk::<12>().ok_or(Error::Packet)?;
        let ipv6: &[u8; IPV6] = ipv6.try_into().map_err(|_| Error::Packet)?;
        let candidate_addr = choose(&self.config.address_plan, &self.hints, hints);
        // Useful only if this node has IPv6 as well.
        let candidate_ipv6 = candidate_ipv6(ipv6).filter(|_| self.hint_ipv6 != [0; IPV6]);
        let entry = self.peers.get_mut(&from).ok_or(Error::Denied)?;
        // Hints overtaken by newer ones are stale. Other traffic is unrelated.
        if entry
            .hinted
            .is_some_and(|(session, last)| session == order.0 && order.1 <= last)
        {
            return Err(Error::Denied);
        }
        entry.hinted = Some(order);
        if entry
            .remote_epoch
            .replace(*epoch)
            .is_some_and(|old| old != *epoch)
        {
            entry.renew_shortcut();
            entry.learned = None;
            self.next_hints = None;
        }
        if !entry.use_direct(now)
            && entry
                .learned
                .is_some_and(|(a, _)| ![candidate_addr, candidate_ipv6].contains(&Some(a)))
        {
            entry.learned = None;
        }
        entry.candidate = candidate_addr.map(|a| (a, now));
        entry.candidate_ipv6 = candidate_ipv6.map(|a| (a, now));
        Ok(Action::None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Ipv4Cidr;

    #[test]
    fn ipv6_candidates_are_global_and_unprivileged() {
        let hint = |ip: &str, port: u16| {
            let ip: Ipv6Addr = ip.parse().unwrap();
            let mut bytes = [0; IPV6];
            bytes[..16].copy_from_slice(&ip.octets());
            bytes[16..].copy_from_slice(&port.to_be_bytes());
            candidate_ipv6(&bytes)
        };
        for good in ["2a01:4f8::1", "2600:1f18::2", "2001:4860::8888"] {
            assert_eq!(hint(good, 4000).unwrap().ip().to_string(), good);
        }
        for bad in [
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "fe80::1",
            "fd4c:4559:1::2",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2001:20::1",
            "2002:808:808::1",
            "3fff::1",
            "64:ff9b::808:808",
        ] {
            assert!(hint(bad, 4000).is_none(), "{bad}");
        }
        assert!(hint("2a01:4f8::1", 53).is_none());
        assert!(candidate_ipv6(&[0; IPV6]).is_none());
    }

    #[test]
    fn same_lan_or_public_only_and_respects_custom_address_plan_exclusions() {
        let plan = AddressPlan {
            ipv4_prefix: [10, 244],
            excluded_ipv4: vec![Ipv4Cidr::host(Ipv4Addr::new(10, 7, 0, 1))],
            ..Default::default()
        };
        let local = [192, 168, 1, 1, 88, 66, 8, 8, 8, 8, 40, 90];
        let mut remote = [192, 168, 1, 2, 88, 67, 8, 8, 8, 8, 40, 91];
        assert_eq!(
            choose(&plan, &local, &remote),
            Some(([192, 168, 1, 2], 22595).into())
        );
        remote[6] = 9;
        assert_eq!(
            choose(&plan, &local, &remote),
            Some(([9, 8, 8, 8], 10331).into())
        );
        remote[2] = 2;
        for bad in [
            [127, 0, 0, 1],
            [10, 244, 0, 42],
            [10, 7, 0, 1],
            [169, 254, 169, 254],
            [255, 255, 255, 255],
            [10, 1, 0, 1],
            [100, 65, 0, 1],
        ] {
            remote[6..10].copy_from_slice(&bad);
            assert!(choose(&plan, &local, &remote).is_none());
        }
        // Excluded CIDR is also rejected on matching LAN /24.
        let excl_local = [10, 7, 0, 2, 88, 66, 0, 0, 0, 0, 0, 0];
        let excl_remote = [10, 7, 0, 1, 88, 67, 0, 0, 0, 0, 0, 0];
        assert!(choose(&plan, &excl_local, &excl_remote).is_none());

        remote[6..10].copy_from_slice(&[8, 8, 8, 8]);
        remote[10] = 0;
        assert!(choose(&plan, &local, &remote).is_none());
    }
}

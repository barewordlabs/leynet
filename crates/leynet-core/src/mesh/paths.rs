//! Managed direct-UDP candidate negotiation (`PATHS`, tag `10`).
//!
//! Candidates are filtered strictly against the active [`AddressPlan`] and
//! reserved IPv4 ranges; only a Noise handshake may go to an unconfirmed
//! candidate.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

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
            }
        }
        self.hints = hints;
        self.next_hints = None;
    }

    pub(super) fn announce_hints(&mut self, now: Instant, output: &mut Vec<Datagram>) {
        if self.hints == [0; 12] || self.next_hints.is_some_and(|t| t > now) {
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
            let mut payload = [PATHS; 21];
            payload[1..9].copy_from_slice(&self.path_epoch);
            payload[9..].copy_from_slice(&self.hints);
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
        let hints: &[u8; 12] = bytes.try_into().map_err(|_| Error::Packet)?;
        let candidate_addr = choose(&self.config.address_plan, &self.hints, hints);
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
                .is_some_and(|(a, _)| Some(a) != candidate_addr)
        {
            entry.learned = None;
        }
        entry.candidate = candidate_addr.map(|a| (a, now));
        Ok(Action::None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Ipv4Cidr;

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

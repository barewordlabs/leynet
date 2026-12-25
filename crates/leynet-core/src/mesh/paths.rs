//! Managed direct-UDP candidate negotiation (`PATHS`, tag `10`).
//!
//! A peer offers one IPv4 and one IPv6 candidate. Both are filtered strictly
//! against the active [`AddressPlan`] and reserved ranges, and only a Noise
//! handshake may go to an unconfirmed candidate. The same handshake frame goes
//! to both, and the first answer decides.

use crate::Instant;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::{Datagram, Mesh, ReceivedAction};
use crate::config::AddressPlan;
use crate::identity::Id;
use crate::{Error, Result};

pub(super) const PATHS: u8 = 10;

fn candidate(plan: &AddressPlan, bytes: &[u8], lan: bool) -> Option<SocketAddr> {
    let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
    let port = u16::from_be_bytes([bytes[4], bytes[5]]);
    let [a, b, c, d] = ip.octets();
    #[cfg(feature = "simulation")]
    if lan && ip.is_loopback() && port >= 1024 && crate::simulation::loopback_paths() {
        return Some(SocketAddr::from((ip, port)));
    }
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
        let had_lan = self.hints[..6] != [0; 6];
        let lan_changed = self.hints[..6] != hints[..6];
        self.hints = hints;
        if lan_changed && had_lan {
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
        // Re-evaluate already-received peer hints against our updated local/STUN
        // addresses so out-of-order startup or late STUN answers upgrade at once.
        for entry in self.peers.values_mut() {
            if let Some((remote_v4, _, at)) = entry.remote_hints {
                entry.candidate =
                    choose(&self.config.address_plan, &self.hints, &remote_v4).map(|a| (a, at));
            }
        }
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
            for entry in self.peers.values_mut() {
                if let Some((_, remote_v6, at)) = entry.remote_hints {
                    entry.candidate_ipv6 = candidate_ipv6(&remote_v6)
                        .filter(|_| self.hint_ipv6 != [0; IPV6])
                        .map(|a| (a, at));
                }
            }
            self.next_hints = None;
        }
    }

    pub(super) fn announce_hints(&mut self, now: Instant, output: &mut Vec<Datagram>) {
        if self.hints == [0; 12] && self.hint_ipv6 == [0; IPV6]
            || self.next_hints.is_some_and(|t| t > now)
        {
            return;
        }
        // Do not burn a 10-second backoff before any peer link is actually live.
        if !self.active_peers.iter().any(|id| {
            self.peers
                .get(id)
                .is_some_and(|entry| entry.link.live(now) && entry.link.permits(PATHS, now))
        }) {
            return;
        }
        let seeking = self.active_peers.iter().any(|id| {
            self.peers
                .get(id)
                .is_some_and(|entry| !entry.dormant && !entry.use_direct(now))
        });
        self.next_hints = Some(now + Duration::from_secs(if seeking { 2 } else { 10 }));
        for id in self.active_peers.iter().copied().collect::<Vec<_>>() {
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
            if let Ok(bytes) = entry.link.seal(
                (self.identity.id, id),
                [&[], &payload],
                now,
                &mut self.scratch.plain,
            ) && let Ok(d) = self.wrap(id, bytes, None, now)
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
    ) -> Result<ReceivedAction> {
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
        entry.remote_hints = Some((*hints, *ipv6, now));
        entry.candidate = candidate_addr.map(|a| (a, now));
        entry.candidate_ipv6 = candidate_ipv6.map(|a| (a, now));
        Ok(ReceivedAction::None)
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

    #[test]
    fn hints_received_before_local_address_upgrade_on_set_udp_hints() {
        use crate::config::MeshConfig;
        use crate::identity::Identity;
        use crate::mesh::Contact;

        let now = Instant::now();
        let owner_id = Identity::generate().unwrap();
        let peer_id = Identity::generate().unwrap();
        let cfg = MeshConfig {
            app_domain: crate::config::app_domain_from_namespace("com.example.paths"),
            ..Default::default()
        };
        let peer_contact = Contact {
            name: "peer".into(),
            card: peer_id.contact(),
            access: Default::default(),
            automatic: false,
            endpoint: Some(cfg.port_plan.switch_marker()),
            via: None,
            meet: None,
        };
        let mut mesh = Mesh::new(owner_id, vec![peer_contact], cfg).unwrap();
        mesh.set_managed_owner().unwrap();

        // Peer sends LAN hints while local mesh still has uninitialized [0; 12].
        let remote_v4 = [192, 168, 1, 20, 0x20, 0x01, 0, 0, 0, 0, 0, 0];
        let mut payload = [0u8; 8 + 12 + IPV6];
        payload[..8].copy_from_slice(&1u64.to_be_bytes());
        payload[8..20].copy_from_slice(&remote_v4);
        mesh.learn_hints(peer_id.id, &payload, ([1; 8], 1), now)
            .unwrap();
        assert!(mesh.peers.get(&peer_id.id).unwrap().candidate.is_none());

        // Local LAN address arrives later: candidate must be derived immediately
        // without waiting for a peer re-announcement.
        let local_v4 = [192, 168, 1, 10, 0x20, 0x00, 0, 0, 0, 0, 0, 0];
        mesh.set_udp_hints(local_v4);
        assert_eq!(
            mesh.peers
                .get(&peer_id.id)
                .unwrap()
                .candidate
                .map(|(a, _)| a),
            Some(([192, 168, 1, 20], 0x2001).into())
        );

        // Announcing hints while no peer link is live must not burn a 10s backoff.
        let mut out = Vec::new();
        mesh.announce_hints(now, &mut out);
        assert!(out.is_empty());
        assert!(mesh.next_hints.is_none());
    }

    #[test]
    fn managed_direct_path_reliability_soak() {
        use crate::config::MeshConfig;
        use crate::identity::Identity;
        use crate::mesh::{Contact, Datagram};

        let mut now = Instant::now();
        for round in 0..12u8 {
            let owner_id = Identity::generate().unwrap();
            let member_id = Identity::generate().unwrap();
            let cfg = MeshConfig {
                app_domain: crate::config::app_domain_from_namespace("com.example.paths.soak"),
                ..Default::default()
            };
            let marker = cfg.port_plan.switch_marker();

            let owner_contact = Contact {
                name: "owner".into(),
                card: owner_id.contact(),
                access: Default::default(),
                automatic: false,
                endpoint: Some(marker),
                via: None,
                meet: None,
            };
            let member_contact = Contact {
                name: "member".into(),
                card: member_id.contact(),
                access: Default::default(),
                automatic: false,
                endpoint: Some(marker),
                via: None,
                meet: None,
            };

            let owner_peer_id = owner_id.id;
            let member_peer_id = member_id.id;
            let mut owner = Mesh::new(owner_id, vec![member_contact], cfg.clone()).unwrap();
            owner.set_managed_owner().unwrap();
            let mut member = Mesh::new(member_id, vec![owner_contact], cfg).unwrap();
            member.set_managed_member(owner_peer_id).unwrap();

            let owner_port = 41000u16 + u16::from(round) * 2;
            let member_port = owner_port + 1;
            let owner_lan: SocketAddr = ([192, 168, 50, 10], owner_port).into();
            let member_lan: SocketAddr = ([192, 168, 50, 11], member_port).into();
            let owner_pub: SocketAddr = ([11, 12, 13, 14], owner_port).into();
            let member_pub: SocketAddr = ([21, 22, 23, 24], member_port).into();
            let owner_v6: SocketAddr =
                ("2a01:4f8::10".parse::<Ipv6Addr>().unwrap(), owner_port).into();
            let member_v6: SocketAddr =
                ("2a01:4f8::11".parse::<Ipv6Addr>().unwrap(), member_port).into();

            let encode_v4 = |lan: Option<SocketAddr>, public: Option<SocketAddr>| {
                let mut out = [0u8; 12];
                if let Some(SocketAddr::V4(a)) = lan {
                    out[..4].copy_from_slice(&a.ip().octets());
                    out[4..6].copy_from_slice(&a.port().to_be_bytes());
                }
                if let Some(SocketAddr::V4(a)) = public {
                    out[6..10].copy_from_slice(&a.ip().octets());
                    out[10..12].copy_from_slice(&a.port().to_be_bytes());
                }
                out
            };

            // Vary hint ordering across rounds:
            // mode 0: both set LAN hints before link establishment
            // mode 1: owner sets LAN hints late (after receiving member PATHS)
            // mode 2: member sets LAN hints late + drop first direct hello
            // mode 3: late STUN public IPv4 on different NATs
            // mode 4: late global IPv6 upgrade
            // mode 5: LAN hints followed by reset_meeting_leg preserving shortcut
            let mode = round % 6;
            if mode == 0 || mode == 5 {
                owner.set_udp_hints(encode_v4(Some(owner_lan), None));
                member.set_udp_hints(encode_v4(Some(member_lan), None));
            } else if mode == 1 {
                member.set_udp_hints(encode_v4(Some(member_lan), None));
            } else if mode == 2 {
                owner.set_udp_hints(encode_v4(Some(owner_lan), None));
            } else if mode == 3 {
                owner.set_udp_hints(encode_v4(Some(owner_lan), None));
                member.set_udp_hints(encode_v4(Some(([10, 99, 1, 5], member_port).into()), None));
            }

            let mut dropped_first_hello = false;
            let mut upgraded = false;
            let mut late_applied = false;
            for step in 0..80u32 {
                now += Duration::from_millis(200);
                if !late_applied && step == 4 {
                    late_applied = true;
                    match mode {
                        1 => owner.set_udp_hints(encode_v4(Some(owner_lan), None)),
                        2 => member.set_udp_hints(encode_v4(Some(member_lan), None)),
                        3 => {
                            owner.set_udp_hints(encode_v4(Some(owner_lan), Some(owner_pub)));
                            member.set_udp_hints(encode_v4(
                                Some(([10, 99, 1, 5], member_port).into()),
                                Some(member_pub),
                            ));
                        }
                        4 => {
                            let SocketAddr::V6(ov6) = owner_v6 else {
                                unreachable!()
                            };
                            let SocketAddr::V6(mv6) = member_v6 else {
                                unreachable!()
                            };
                            owner.set_udp_ipv6_hint(Some((*ov6.ip(), ov6.port())));
                            member.set_udp_ipv6_hint(Some((*mv6.ip(), mv6.port())));
                        }
                        _ => {}
                    }
                }

                let mut queue: Vec<(bool, Datagram)> = Vec::new();
                for d in owner.tick(now) {
                    queue.push((true, d));
                }
                for d in member.tick(now) {
                    queue.push((false, d));
                }

                let mut idx = 0;
                while idx < queue.len() {
                    let (from_owner, Datagram(to_addr, bytes)) = queue[idx].clone();
                    idx += 1;
                    let is_direct = to_addr != marker;
                    if mode == 2 && is_direct && !dropped_first_hello {
                        dropped_first_hello = true;
                        continue;
                    }
                    let src_addr = if !is_direct {
                        marker
                    } else if from_owner {
                        match mode {
                            3 => owner_pub,
                            4 => owner_v6,
                            _ => owner_lan,
                        }
                    } else {
                        match mode {
                            3 => member_pub,
                            4 => member_v6,
                            _ => member_lan,
                        }
                    };
                    let receiver = if from_owner { &mut member } else { &mut owner };
                    if let Ok(action) = receiver.receive(src_addr, &bytes, now) {
                        match action {
                            crate::mesh::Action::Send(reply) => {
                                queue.push((!from_owner, reply));
                            }
                            crate::mesh::Action::Introduce(a, b) => {
                                queue.push((!from_owner, a));
                                queue.push((!from_owner, b));
                            }
                            _ => {}
                        }
                    }
                }

                if owner.uses_shortcut(member_peer_id, now)
                    && member.uses_shortcut(owner_peer_id, now)
                {
                    upgraded = true;
                    break;
                }
            }
            assert!(
                upgraded,
                "round {round} (mode {mode}) failed to establish managed direct UDP shortcut"
            );

            if mode == 5 {
                let rev_before = member.peer_path_revision(owner_peer_id);
                member.reset_meeting_leg(owner_peer_id, now);
                assert_eq!(
                    member.peer_path_revision(owner_peer_id),
                    rev_before,
                    "meeting leg reset must preserve live direct UDP shortcut without fencing"
                );
                assert!(member.uses_shortcut(owner_peer_id, now));
            }
        }
    }
}

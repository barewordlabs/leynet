use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::{Access, Action, Contact, DirectCheck, Layer, Mesh};
use crate::config::{AddressPlan, Ipv4Cidr, MeshConfig, PortPlan};
use crate::identity::{Id, Identity, card_id};

#[cfg(feature = "channel")]
mod roaming;

#[test]
fn idle_roster_links_have_a_fixed_memory_budget() {
    // Includes the offer override present only in test builds.
    assert!(size_of::<super::link::Link>() <= 512);
}

#[test]
fn delayed_packets_deliver_once_without_rewinding_address_or_service_permission() {
    let left = Identity::from_secret([91; 32]).unwrap();
    let right = Identity::from_secret([92; 32]).unwrap();
    let old: SocketAddr = ([192, 0, 2, 1], 5001).into();
    let new: SocketAddr = ([192, 0, 2, 20], 5020).into();
    let receiver: SocketAddr = ([192, 0, 2, 2], 5002).into();
    let contact = |peer: &Identity, addr| Contact {
        name: peer.id.text(),
        card: peer.contact(),
        endpoint: Some(addr),
        via: None,
        meet: None,
        automatic: false,
        access: Access::default(),
    };
    let a = contact(&left, old);
    let b = contact(&right, receiver);
    let plan = AddressPlan::default();
    let mut host = Mesh::new(left, vec![b], MeshConfig::default()).unwrap();
    let mut client = Mesh::new(right, vec![a], MeshConfig::default()).unwrap();
    let start = Instant::now();
    let at = |t| start + Duration::from_secs(t);
    let open = |sender: &mut Mesh, target: &mut Mesh, src, dest| {
        let hello = sender.tick(start).remove(0);
        let Action::Send(reply) = target.receive(src, &hello.1, start).unwrap() else {
            panic!("missing handshake reply")
        };
        sender.receive(dest, &reply.1, start).unwrap();
    };
    open(&mut host, &mut client, old, receiver);
    open(&mut client, &mut host, receiver, old);
    host.share_service_with(Some(client.id()), None).unwrap();
    host.receive(receiver, &client.tick(at(1))[0].1, at(1))
        .unwrap();
    client.receive(old, &host.tick(at(1))[0].1, at(1)).unwrap();
    assert!(client.can_reach_service(host.id(), at(1)));

    let mut frame = plan.mac_of(client.id()).to_vec();
    frame.extend(plan.mac_of(host.id()));
    frame.extend([0x88, 0xb5]);
    let send = |node: &mut Mesh, t| node.transmit(Layer::Ethernet, &frame, at(t)).remove(0);
    let late_frame = send(&mut host, 9);
    let late_offer = host.tick(at(11)).remove(0);
    host.share_service_with(None, None).unwrap();
    let withdrawal = host.tick(at(12)).remove(0);
    client.receive(new, &withdrawal.1, at(12)).unwrap();
    assert!(!client.can_reach_service(host.id(), at(12)));
    client.receive(old, &late_offer.1, at(13)).unwrap();
    assert!(!client.can_reach_service(host.id(), at(13)));
    let Action::Frame(Layer::Ethernet, delivered) =
        client.receive(old, &late_frame.1, at(14)).unwrap()
    else {
        panic!("valid late payload did not arrive")
    };
    assert_eq!(delivered, frame);
    assert!(client.receive(old, &late_frame.1, at(14)).is_err());
    assert_eq!(client.status(at(14))[0].endpoint, Some(new));
    let current = send(&mut host, 15);
    assert!(!client.status(at(42))[0].online);

    let hello = client.tick(at(43)).remove(0);
    let Action::Send(reply) = host.receive(receiver, &hello.1, at(43)).unwrap() else {
        panic!("missing refresh handshake")
    };
    client.receive(old, &current.1, at(44)).unwrap();
    client.receive(new, &reply.1, at(45)).unwrap();
    let peer = &client.status(at(45))[0];
    assert!(peer.online);
    assert_eq!(peer.endpoint, Some(old));
    assert!(!peer.gateway);
}

#[test]
fn local_discovery_respects_custom_address_plan_and_never_persists_sightings() {
    let a = Identity::from_secret([51; 32]).unwrap();
    let b = Identity::from_secret([52; 32]).unwrap();
    let c = Identity::from_secret([53; 32]).unwrap();
    let src: SocketAddr = ([192, 168, 1, 11], 49151).into();
    let dst: SocketAddr = ([192, 168, 1, 12], 49152).into();
    let peer = |i: &Identity| Contact {
        name: i.id.text(),
        card: i.contact(),
        endpoint: None,
        via: None,
        meet: None,
        automatic: false,
        access: Access::default(),
    };
    let cfg = MeshConfig {
        address_plan: AddressPlan {
            ipv4_prefix: [10, 243],
            excluded_ipv4: vec![
                Ipv4Cidr::host(Ipv4Addr::new(10, 7, 0, 1)),
                Ipv4Cidr::host(Ipv4Addr::new(10, 7, 1, 1)),
            ],
            ..Default::default()
        },
        local_discovery: true,
        ..Default::default()
    };
    let mut fixed = peer(&c);
    fixed.endpoint = Some(src);
    let contact_a = peer(&a);
    let mut left = Mesh::new(a, vec![peer(&b)], cfg.clone()).unwrap();
    let mut right = Mesh::new(b, vec![contact_a.clone()], cfg.clone()).unwrap();
    let mut manual = Mesh::new(
        Identity::from_secret([54; 32]).unwrap(),
        vec![fixed],
        cfg.clone(),
    )
    .unwrap();
    let t = Instant::now();
    assert!(left.tick(t).is_empty() && right.tick(t).is_empty());
    assert!(manual.set_nearby(c.id, Some(dst)).is_err());
    assert!(left.set_nearby(c.id, Some(dst)).is_err());
    for bad in [
        "127.0.0.1:8",
        "[::1]:88",
        "192.168.1.255:33",
        "10.243.7.3:7",
        "10.7.0.1:8",
        "10.7.1.1:8",
        "203.0.113.1:443",
        "192.168.1.4:0",
    ] {
        assert!(
            left.set_nearby(right.id(), Some(bad.parse().unwrap()))
                .is_err(),
            "{bad}"
        );
    }
    left.set_nearby(right.id(), Some(dst)).unwrap();
    right.set_nearby(left.id(), Some(src)).unwrap();
    let hello = left.tick(t).remove(0);
    assert_eq!(hello.0, dst);
    assert!(left.status(t)[0].endpoint.is_none());
    assert!(!left.status(t)[0].online);
    let mut stranger = Mesh::new(c, vec![contact_a], cfg).unwrap();
    assert!(stranger.receive(src, &hello.1, t).is_err());
    let Action::Send(yes) = right.receive(src, &hello.1, t).unwrap() else {
        panic!()
    };
    left.receive(dst, &yes.1, t).unwrap();
    let hello = right.tick(t).remove(0);
    let Action::Send(yes) = left.receive(dst, &hello.1, t).unwrap() else {
        panic!()
    };
    right.receive(src, &yes.1, t).unwrap();
    left.receive(dst, &right.tick(t)[0].1, t).unwrap();
    right.receive(src, &left.tick(t)[0].1, t).unwrap();
    left.set_nearby(right.id(), None).unwrap();
    assert!(left.status(t)[0].online);
    assert_eq!(left.status(t)[0].endpoint, Some(dst));
    assert!(left.tick(t + Duration::from_secs(31)).is_empty());
    let moved = SocketAddr::from(([192, 168, 2, 14], 51000));
    left.set_nearby(right.id(), Some(moved)).unwrap();
    assert_eq!(left.tick(t + Duration::from_secs(32))[0].0, moved);
}

#[test]
fn managed_paths_authenticate_before_upgrade_and_survive_independent_outages() {
    exercise_paths(false);
}

#[test]
fn direct_only_pair_requires_confirmed_udp_and_never_falls_back() {
    exercise_paths(true);
}

fn exercise_paths(direct_only: bool) {
    let custom_ports = PortPlan {
        mesh_udp: 49100,
        switch_ws: 49102,
    };
    let custom_plan = AddressPlan {
        ipv4_prefix: [172, 24],
        ipv6_prefix: [0xfd, 0xaa, 0xbb, 0xcc, 0, 2, 0, 0],
        mac_prefix: [0x02, 0xaa],
        excluded_ipv4: Vec::new(),
    };
    let cfg = MeshConfig {
        address_plan: custom_plan.clone(),
        port_plan: custom_ports,
        relay: true,
        ..Default::default()
    };
    let marker = custom_ports.switch_marker();
    let left = Identity::from_secret([73; 32]).unwrap();
    let right = Identity::from_secret([74; 32]).unwrap();
    let contact = |peer: &Identity| Contact {
        card: peer.contact(),
        name: peer.id.text(),
        endpoint: Some(marker),
        via: None,
        meet: None,
        automatic: false,
        access: Access::Packets,
    };
    let left_key = left.public_key();
    let right_key = right.public_key();
    let a = contact(&left);
    let b = contact(&right);
    let mut owner = Mesh::new(left, vec![b], cfg.clone()).unwrap();
    let mut member = Mesh::new(
        right,
        vec![a],
        MeshConfig {
            relay: false,
            ..cfg
        },
    )
    .unwrap();
    owner.set_managed_owner().unwrap();
    member.set_managed_member(owner.id()).unwrap();
    if direct_only {
        owner
            .restrict_pair(super::HostPolicy::Packets {
                peer: right_key,
                direct_only,
            })
            .unwrap();
        member
            .restrict_pair(super::HostPolicy::Packets {
                peer: left_key,
                direct_only,
            })
            .unwrap();
        let mut expanded = vec![2, 2];
        expanded.extend_from_slice(&[23; 32]);
        assert!(
            member
                .roster(owner.id(), &expanded, Duration::ZERO, Instant::now())
                .is_err()
        );
        assert!(
            member
                .roster(owner.id(), &[0], Duration::ZERO, Instant::now())
                .is_err()
        );
        assert_eq!(member.status(Instant::now()).len(), 1);
    }
    owner.set_udp_hints([192, 168, 1, 9, 32, 0, 11, 12, 13, 14, 42, 0]);
    member.set_udp_hints([0, 0, 0, 0, 0, 0, 21, 22, 23, 24, 52, 0]);
    let start = Instant::now();
    let owner_wan: SocketAddr = ([11, 12, 13, 14], 42 * 256).into();
    let member_wan: SocketAddr = ([21, 22, 23, 24], 52 * 256).into();
    // One reply may cross a session change. More would mean a stuck session.
    let late = std::cell::Cell::new(0);
    let traffic = |sender: &mut Mesh,
                   receiver: &mut Mesh,
                   src: SocketAddr,
                   dest: SocketAddr,
                   when: Instant,
                   udp: bool,
                   relay: bool| {
        for packet in sender.tick(when) {
            let (from, to) = if packet.0 == marker {
                if !relay {
                    continue;
                }
                (marker, marker)
            } else {
                assert_eq!(packet.0, dest);
                if !udp {
                    continue;
                }
                (src, dest)
            };
            if let Ok(Action::Send(reply)) = receiver.receive(from, &packet.1, when) {
                // A directory acknowledgement can take the primary path before
                // this side has confirmed the direct one.
                let back = if reply.0 == marker { marker } else { to };
                if back != marker || relay {
                    late.set(late.get() + u32::from(sender.receive(back, &reply.1, when).is_err()));
                }
            }
        }
    };
    let step = |a: &mut Mesh, b: &mut Mesh, seconds, udp, relay| {
        let when = start + Duration::from_secs(seconds);
        traffic(a, b, owner_wan, member_wan, when, udp, relay);
        traffic(b, a, member_wan, owner_wan, when, udp, relay);
        when
    };
    let check = |from: &mut Mesh, to: &mut Mesh, when, via, address| {
        let peer = &from.status(when)[0];
        assert!(peer.online);
        assert_eq!(peer.relayed, via == marker);
        if direct_only {
            let mut frame = vec![0; 20];
            frame[0] = 0x45;
            frame[2..4].copy_from_slice(&20u16.to_be_bytes());
            frame[12..16].copy_from_slice(&custom_plan.ipv4_of(from.id()).octets());
            frame[16..20].copy_from_slice(&custom_plan.ipv4_of(to.id()).octets());
            assert_eq!(from.pair_direct_ready(when), via != marker);
            let packets = from.transmit(Layer::Ip, &frame, when);
            if via == marker {
                assert!(packets.is_empty());
            } else {
                assert_eq!(packets.len(), 1);
                assert_eq!(packets[0].0, via);
                assert!(
                    matches!(to.receive(address,&packets[0].1,when),Ok(Action::Frame(Layer::Ip,x)) if x == frame)
                );
            }
            return;
        }
        let mut frame = custom_plan.mac_of(to.id()).to_vec();
        frame.extend(custom_plan.mac_of(from.id()));
        frame.extend([0x88, 0xb5]);
        let packet = from.transmit(Layer::Ethernet, &frame, when).remove(0);
        assert_eq!(packet.0, via);
        assert!(
            matches!(to.receive(address, &packet.1, when), Ok(Action::Frame(Layer::Ethernet, x)) if x == frame)
        );
        assert!(to.receive(address, &packet.1, when).is_err());
    };
    for t in 0..12 {
        step(&mut owner, &mut member, t, false, true);
    }
    check(
        &mut owner,
        &mut member,
        start + Duration::from_secs(11),
        marker,
        marker,
    );
    assert_eq!(
        owner.status(start + Duration::from_secs(11))[0].direct_check,
        Some(DirectCheck::Internet)
    );
    for t in 12..20 {
        step(&mut owner, &mut member, t, true, true);
    }
    for t in 20..25 {
        step(&mut owner, &mut member, t, true, true);
    }
    check(
        &mut owner,
        &mut member,
        start + Duration::from_secs(24),
        member_wan,
        owner_wan,
    );
    let previous = member.peer_path_revision(owner.id());
    let online = start + Duration::from_secs(24);
    member.reset_meeting_leg(owner.id(), online);
    assert_eq!(
        previous == member.peer_path_revision(owner.id()),
        !direct_only
    );
    owner.reset_peer_path(member.id());
    member.reset_peer_path(owner.id());
    assert_ne!(previous, member.peer_path_revision(owner.id()));
    for t in 25..57 {
        step(&mut owner, &mut member, t, true, false);
    }
    check(
        &mut member,
        &mut owner,
        start + Duration::from_secs(56),
        owner_wan,
        member_wan,
    );
    for t in 57..74 {
        step(&mut owner, &mut member, t, false, true);
    }
    check(
        &mut member,
        &mut owner,
        start + Duration::from_secs(73),
        marker,
        marker,
    );
    assert!(late.get() <= 1);
}

#[test]
fn inner_transport_tags_are_pairwise_distinct() {
    let tags: &[u8] = &[
        0u8,
        super::IP,
        super::ETHERNET,
        super::RELAY,
        super::FORWARD,
        super::REQUEST,
        super::RESPONSE,
        super::MEET,
        super::ENDPOINT,
        super::DIRECTORY,
        super::PATHS,
        #[cfg(feature = "channel")]
        super::CHANNEL,
        super::members::DELTA,
        super::members::APPLIED,
        super::members::INTEREST,
        super::PROBE,
        super::SAMPLE,
    ];
    let unique: std::collections::BTreeSet<u8> = tags.iter().copied().collect();
    assert_eq!(tags.len(), unique.len());
}

#[test]
fn managed_fleet_service_grant_advertises_and_withdraws_cleanly() {
    let cfg = MeshConfig::default();
    let marker = cfg.port_plan.switch_marker();
    let owner_id = Identity::from_secret([81; 32]).unwrap();
    let leaf_id = Identity::from_secret([82; 32]).unwrap();
    let contact = |peer: &Identity| Contact {
        card: peer.contact(),
        name: peer.id.text(),
        endpoint: Some(marker),
        via: None,
        meet: None,
        automatic: false,
        access: Access::Services,
    };
    let leaf_contact = contact(&leaf_id);
    let owner_contact = contact(&owner_id);
    let mut owner = Mesh::new(owner_id, vec![leaf_contact], cfg.clone()).unwrap();
    let mut leaf = Mesh::new(leaf_id, vec![owner_contact], cfg).unwrap();
    owner.set_managed_owner().unwrap();
    leaf.set_managed_member(owner.id()).unwrap();
    leaf.set_gateway(true);
    let grant = zeroize::Zeroizing::new([0x5a; 16]);
    leaf.set_fleet_service_grant(Some(grant.clone()));

    let start = Instant::now();
    for sec in 0..8 {
        let now = start + Duration::from_secs(sec);
        for d in owner.tick(now) {
            if let Ok(Action::Send(reply)) = leaf.receive(marker, &d.1, now) {
                let _ = owner.receive(marker, &reply.1, now);
            }
        }
        for d in leaf.tick(now) {
            if let Ok(Action::Send(reply)) = owner.receive(marker, &d.1, now) {
                let _ = leaf.receive(marker, &reply.1, now);
            }
        }
    }
    let settled = start + Duration::from_secs(8);
    let status = owner.status(settled);
    assert!(status[0].online);
    assert!(status[0].gateway);
    assert!(status[0].service_grant);
    assert_eq!(
        owner
            .peer_service_grant(leaf.id(), settled)
            .unwrap()
            .as_slice(),
        grant.as_slice()
    );

    leaf.set_fleet_service_grant(None);
    for sec in 9..13 {
        let now = start + Duration::from_secs(sec);
        for d in leaf.tick(now) {
            let _ = owner.receive(marker, &d.1, now);
        }
    }
    let after = start + Duration::from_secs(13);
    let status = owner.status(after);
    assert!(status[0].gateway);
    assert!(!status[0].service_grant);
    assert!(owner.peer_service_grant(leaf.id(), after).is_err());
}

#[cfg(feature = "channel")]
#[test]
fn channel_frames_do_not_collide_with_paths_on_managed_switched_link() {
    let scope = crate::channel::AppScope::try_new(3).unwrap();
    let cfg = MeshConfig::default();
    let marker = cfg.port_plan.switch_marker();
    let owner_id = Identity::from_secret([91; 32]).unwrap();
    let leaf_id = Identity::from_secret([92; 32]).unwrap();
    let contact = |peer: &Identity| Contact {
        card: peer.contact(),
        name: peer.id.text(),
        endpoint: Some(marker),
        via: None,
        meet: None,
        automatic: false,
        access: Access::Services,
    };
    let leaf_contact = contact(&leaf_id);
    let owner_contact = contact(&owner_id);
    let mut owner = Mesh::new(owner_id, vec![leaf_contact], cfg.clone()).unwrap();
    let mut leaf = Mesh::new(leaf_id, vec![owner_contact], cfg).unwrap();
    owner.set_managed_owner().unwrap();
    leaf.set_managed_member(owner.id()).unwrap();
    owner.grant_app_scope(leaf.id(), scope).unwrap();
    leaf.grant_app_scope(owner.id(), scope).unwrap();

    let start = Instant::now();
    for sec in 0..8 {
        let now = start + Duration::from_secs(sec);
        for d in owner.tick(now) {
            if let Ok(Action::Send(reply)) = leaf.receive(marker, &d.1, now) {
                let _ = owner.receive(marker, &reply.1, now);
            }
        }
        for d in leaf.tick(now) {
            if let Ok(Action::Send(reply)) = owner.receive(marker, &d.1, now) {
                let _ = leaf.receive(marker, &reply.1, now);
            }
        }
    }
    let now = start + Duration::from_secs(8);
    let payload = b"LNC1-managed-switched-check";
    let (dgram, _rev) = owner
        .send_channel_frame(leaf.id(), scope, payload, now)
        .unwrap();
    match leaf.receive(marker, &dgram.1, now).unwrap() {
        Action::Channel {
            from,
            scope: rx_scope,
            body,
            ..
        } => {
            assert_eq!(from, owner.id());
            assert_eq!(rx_scope, scope);
            assert_eq!(body, payload);
        }
        _ => panic!("expected Action::Channel"),
    }
}

fn pinned(id: &Identity, endpoint: SocketAddr) -> Contact {
    Contact {
        name: id.id.text(),
        card: id.contact(),
        endpoint: Some(endpoint),
        via: None,
        meet: None,
        automatic: false,
        access: Access::Full,
    }
}

const SRC: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)), 4101);
const DST: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)), 4102);

fn pair() -> crate::Result<(Mesh, Mesh)> {
    let a = Identity::from_secret([101; 32])?;
    let b = Identity::from_secret([102; 32])?;
    let (to_a, to_b) = (pinned(&a, SRC), pinned(&b, DST));
    Ok((
        Mesh::new(a, vec![to_b], MeshConfig::default())?,
        Mesh::new(b, vec![to_a], MeshConfig::default())?,
    ))
}

fn answer(node: &mut Mesh, from: SocketAddr, hello: &[u8], now: Instant) -> crate::Result<Vec<u8>> {
    match node.receive(from, hello, now)? {
        Action::Send(reply) => Ok(reply.1),
        other => panic!("expected a handshake reply, got {other:?}"),
    }
}

/// Complete both directions and exchange one heartbeat each.
fn connect(left: &mut Mesh, right: &mut Mesh, now: Instant) -> crate::Result<()> {
    let hello = left.tick(now).remove(0).1;
    let reply = answer(right, SRC, &hello, now)?;
    left.receive(DST, &reply, now)?;
    let hello = right.tick(now).remove(0).1;
    let reply = answer(left, DST, &hello, now)?;
    right.receive(SRC, &reply, now)?;
    for packet in left.tick(now) {
        right.receive(SRC, &packet.1, now)?;
    }
    for packet in right.tick(now) {
        left.receive(DST, &packet.1, now)?;
    }
    Ok(())
}

#[test]
fn sessions_agree_on_revisions_before_any_data() -> crate::Result<()> {
    use crate::compat::Protocol;
    let (mut left, mut right) = pair()?;
    let now = Instant::now();
    assert!(
        left.seal_service_request(right.id(), b"early", now)
            .is_err()
    );
    connect(&mut left, &mut right, now)?;
    for (node, peer) in [(&left, right.id()), (&right, left.id())] {
        let status = node.peer_status(peer, now).unwrap();
        assert!(status.online);
        let agreed = status.negotiated.unwrap();
        assert_eq!(agreed.version(Protocol::Mesh), Some(1));
        assert_eq!(
            agreed.version(Protocol::Channel),
            cfg!(feature = "channel").then_some(1)
        );
        assert_eq!(agreed.version(Protocol::Rpc), None);
    }
    Ok(())
}

#[test]
fn an_incompatible_peer_is_reported_on_both_sides_and_never_connects() -> crate::Result<()> {
    use crate::compat::{Offer, Protocol};
    let (mut left, mut right) = pair()?;
    let now = Instant::now();
    // Requires a family the other side does not offer.
    let entry = left.peers.get_mut(&right.id()).unwrap();
    entry.link.offer = Some(
        Offer::default()
            .with(Protocol::Mesh, true)?
            .with(Protocol::Join, true)?,
    );
    let hello = left.tick(now).remove(0).1;
    let reply = answer(&mut right, SRC, &hello, now)?;
    assert!(left.receive(DST, &reply, now).is_err());
    for (node, peer) in [(&left, right.id()), (&right, left.id())] {
        let status = node.peer_status(peer, now).unwrap();
        assert_eq!(status.state, super::PeerState::Incompatible);
        assert!(!status.online && status.negotiated.is_none());
    }
    assert!(left.seal_service_request(right.id(), b"x", now).is_err());
    // An upgrade on one side recovers without restarting the other.
    left.peers.get_mut(&right.id()).unwrap().link.offer = None;
    let later = now + Duration::from_secs(4);
    connect(&mut left, &mut right, later)?;
    assert!(left.status(later)[0].online && right.status(later)[0].online);
    Ok(())
}

#[test]
fn forged_handshakes_cost_no_state_and_never_delay_the_real_peer() -> crate::Result<()> {
    let (mut left, mut right) = pair()?;
    let now = Instant::now();
    let hello = left.tick(now).remove(0).1;
    assert_eq!(hello.len(), super::link::HELLO);
    // Every single-byte corruption and every truncation is refused, including
    // one that only changes the initiation stamp.
    for at in 4..hello.len() {
        let mut forged = hello.clone();
        forged[at] ^= 1;
        assert!(right.receive(SRC, &forged, now).is_err(), "byte {at}");
    }
    for len in 0..hello.len() {
        assert!(right.receive(SRC, &hello[..len], now).is_err());
    }
    for n in 0..500u32 {
        let mut forged = hello.clone();
        forged[45..49].copy_from_slice(&n.to_be_bytes());
        assert!(right.receive(SRC, &forged, now).is_err());
    }
    // The limiter was never charged, so the genuine frame still answers now.
    let reply = answer(&mut right, SRC, &hello, now)?;
    for at in 4..reply.len() {
        let mut forged = reply.clone();
        forged[at] ^= 1;
        assert!(left.receive(DST, &forged, now).is_err());
    }
    left.receive(DST, &reply, now)?;
    Ok(())
}

#[test]
fn replayed_handshakes_cannot_displace_a_live_attempt() -> crate::Result<()> {
    let (mut left, mut right) = pair()?;
    let start = Instant::now();
    let recorded = left.tick(start).remove(0).1;
    answer(&mut right, SRC, &recorded, start)?;
    // The first attempt was lost. The peer tries again with a newer stamp.
    let now = start + Duration::from_secs(4);
    let hello = left.tick(now).remove(0).1;
    let reply = answer(&mut right, SRC, &hello, now)?;
    for ms in (0..1900).step_by(50) {
        let at = now + Duration::from_millis(ms);
        assert!(right.receive(SRC, &recorded, at).is_err());
        assert!(right.receive(SRC, &hello, at).is_err());
    }
    let confirm = now + Duration::from_millis(1900);
    left.receive(DST, &reply, confirm)?;
    let first = left.tick(confirm).remove(0).1;
    right.receive(SRC, &first, confirm)?;
    // A path reset must not make the recording look new again.
    right.reset_peer_path_at(left.id(), confirm);
    let retry = left.id();
    left.reset_peer_path_at(right.id(), confirm);
    let hello = left.tick(confirm).remove(0).1;
    answer(&mut right, SRC, &hello, confirm)?;
    assert!(right.receive(SRC, &recorded, confirm).is_err());
    assert!(right.peer_status(retry, confirm).is_some());
    Ok(())
}

#[test]
fn a_peer_whose_clock_moved_backwards_still_reconnects() -> crate::Result<()> {
    let (mut left, mut right) = pair()?;
    let now = Instant::now();
    let id = left.id();
    right
        .peers
        .get_mut(&id)
        .unwrap()
        .link
        .advance_heard(u64::MAX - 1);
    connect(&mut left, &mut right, now)?;
    assert!(right.status(now)[0].online);
    // Confirmation adopts the lower stamp, so renewals are fresh again.
    let later = now + Duration::from_secs(280);
    let renewal = left
        .tick(later)
        .into_iter()
        .find(|d| d.1[36] == 0)
        .unwrap()
        .1;
    answer(&mut right, SRC, &renewal, later)?;
    assert!(right.receive(SRC, &renewal, later).is_err());
    Ok(())
}

#[cfg(feature = "channel")]
#[test]
fn directory_removal_reset_and_expiry_discard_learned_peer_grants() {
    let now = Instant::now();
    let owner = Identity::from_secret([21; 32]).unwrap();
    let learned = Identity::from_secret([22; 32]).unwrap();
    let contact = Contact {
        name: "Owner".into(),
        card: owner.contact(),
        endpoint: Some(([192, 0, 2, 1], 1511).into()),
        via: None,
        meet: None,
        automatic: false,
        access: Access::Full,
    };
    let mut member = Mesh::new(
        Identity::from_secret([23; 32]).unwrap(),
        vec![contact],
        MeshConfig::default(),
    )
    .unwrap();
    member.set_managed_member(owner.id).unwrap();
    let mut full = vec![0, 0];
    full.extend_from_slice(&learned.public_key());
    let scope = crate::channel::AppScope::try_new(9).unwrap();
    for case in 0..3 {
        member.roster(owner.id, &full, Duration::ZERO, now).unwrap();
        assert!(!member.has_app_scope(learned.id, scope));
        member.grant_app_scope(learned.id, scope).unwrap();
        match case {
            0 => {
                member.roster(owner.id, &[0], Duration::ZERO, now).unwrap();
            }
            1 => member.reset_peer_path_at(owner.id, now),
            _ => member.refresh_roster(now + Duration::from_secs(25), &mut Vec::new()),
        }
        assert!(!member.has_app_scope(learned.id, scope));
    }
}

/// Two members and their owner on a perfect switch. `owner_up` and `rooms`
/// decide which legs deliver. Direct UDP is never available.
struct Office {
    owner: Mesh,
    a: Mesh,
    b: Mesh,
    now: Instant,
    owner_up: bool,
    rooms: bool,
}

impl Office {
    fn new(window: Duration) -> crate::Result<Self> {
        let marker = MeshConfig::default().port_plan.switch_marker();
        let keys = [201u8, 202, 203].map(|n| Identity::from_secret([n; 32]));
        let [owner, a, b] = keys;
        let (owner, a, b) = (owner?, a?, b?);
        let card = pinned(&owner, marker);
        let config = MeshConfig {
            offline_window: window,
            ..Default::default()
        };
        let roster = vec![pinned(&a, marker), pinned(&b, marker)];
        let mut owner = Mesh::new(owner, roster, config)?;
        owner.set_managed_owner()?;
        let member = |key| -> crate::Result<Mesh> {
            let mut mesh = Mesh::new(key, vec![card.clone()], MeshConfig::default())?;
            mesh.set_managed_member(card_id(&card.card).unwrap())?;
            Ok(mesh)
        };
        Ok(Self {
            a: member(a)?,
            b: member(b)?,
            owner,
            now: Instant::now(),
            owner_up: true,
            rooms: true,
        })
    }

    fn deliver(&mut self, from: Id, packet: Vec<u8>) {
        let marker = MeshConfig::default().port_plan.switch_marker();
        let to = super::packet_destination(&packet).unwrap();
        let owner = self.owner.id();
        if [from, to].contains(&owner) && !self.owner_up {
            return;
        }
        let now = self.now;
        // A room exists only while both members ask for it.
        if ![from, to].contains(&owner)
            && !(self.rooms
                && self.a.meeting_peers(now).contains(&self.b.id())
                && self.b.meeting_peers(now).contains(&self.a.id()))
        {
            return;
        }
        let node = if to == owner {
            &mut self.owner
        } else if to == self.a.id() {
            &mut self.a
        } else {
            &mut self.b
        };
        if let Ok(Action::Send(reply)) = node.receive(marker, &packet, now) {
            assert_eq!(reply.0, marker);
            self.deliver(to, reply.1);
        }
    }

    fn run(&mut self, seconds: u64) {
        for _ in 0..seconds {
            self.now += Duration::from_secs(1);
            for n in 0..3 {
                let (id, sent) = match n {
                    0 => (self.owner.id(), self.owner.tick(self.now)),
                    1 => (self.a.id(), self.a.tick(self.now)),
                    _ => (self.b.id(), self.b.tick(self.now)),
                };
                for packet in sent {
                    self.deliver(id, packet.1);
                }
            }
        }
    }

    fn connected(&self) -> bool {
        let see = |x: &Mesh, y: &Mesh| x.peer_status(y.id(), self.now).is_some_and(|s| s.online);
        see(&self.a, &self.b) && see(&self.b, &self.a)
    }

    fn stop_owner(&mut self) {
        self.owner_up = false;
        let id = self.owner.id();
        self.a.reset_meeting_leg(id, self.now);
        self.b.reset_meeting_leg(id, self.now);
    }
}

#[test]
fn members_stay_connected_through_an_owner_outage_and_obey_its_window() -> crate::Result<()> {
    use super::DirectoryState;
    let window = Duration::from_secs(600);
    let mut office = Office::new(window)?;
    office.run(20);
    assert!(office.connected());
    assert_eq!(
        office.a.directory_state(office.now),
        DirectoryState::Current
    );
    assert!(office.a.meeting_peers(office.now).is_empty());
    let revision = office.a.peer_path_revision(office.b.id());

    office.stop_owner();
    office.run(90);
    assert!(office.connected());
    // Channels between members keep their path fence across the outage.
    assert_eq!(office.a.peer_path_revision(office.b.id()), revision);
    let DirectoryState::Offline { remaining } = office.a.directory_state(office.now) else {
        panic!("the outage must be visible")
    };
    assert!(remaining <= window - Duration::from_secs(88));

    // The owner returns, keeps both members and takes delivery back.
    office.owner_up = true;
    office.run(30);
    assert!(office.connected());
    assert_eq!(
        office.a.directory_state(office.now),
        DirectoryState::Current
    );

    office.stop_owner();
    office.run(601);
    assert_eq!(
        office.a.directory_state(office.now),
        DirectoryState::Missing
    );
    assert!(!office.connected());
    assert_eq!(office.a.status(office.now).len(), 1);
    Ok(())
}

#[test]
fn a_restarted_owner_never_drops_members_but_a_removed_member_goes_at_once() -> crate::Result<()> {
    let marker = MeshConfig::default().port_plan.switch_marker();
    let config = MeshConfig {
        offline_window: Duration::from_secs(3600),
        ..Default::default()
    };
    let rebuild = |cards: Vec<Contact>| -> crate::Result<Mesh> {
        let mut owner = Mesh::new(Identity::from_secret([201; 32])?, cards, config.clone())?;
        owner.set_managed_owner()?;
        Ok(owner)
    };
    let (a, b) = (
        Identity::from_secret([202; 32])?,
        Identity::from_secret([203; 32])?,
    );
    let mut office = Office::new(Duration::from_secs(3600))?;
    office.run(20);
    office.stop_owner();
    office.run(10);
    office.owner = rebuild(vec![pinned(&a, marker), pinned(&b, marker)])?;
    office.owner_up = true;
    for _ in 0..60 {
        office.run(1);
        assert!(office.connected());
    }
    // Removal takes effect with the first directory the other member gets.
    office.stop_owner();
    office.owner = rebuild(vec![pinned(&a, marker)])?;
    office.owner_up = true;
    office.run(12);
    assert!(office.a.peer_status(b.id, office.now).is_none());
    assert!(!office.connected());
    Ok(())
}

#[test]
fn a_zero_window_ends_the_directory_with_the_owner() -> crate::Result<()> {
    let mut office = Office::new(Duration::ZERO)?;
    office.run(20);
    assert!(office.connected());
    assert!(office.a.directory_snapshot(office.now).is_none());
    office.stop_owner();
    assert_eq!(office.a.status(office.now).len(), 1);
    assert!(!office.a.is_authorized(office.now));
    assert!(office.a.meeting_peers(office.now).is_empty());
    Ok(())
}

#[test]
fn a_restarted_member_resumes_from_its_snapshot_until_the_window_ends() -> crate::Result<()> {
    let mut office = Office::new(Duration::from_secs(600))?;
    office.run(20);
    let saved = office.a.directory_snapshot(office.now).unwrap();
    office.stop_owner();
    let marker = MeshConfig::default().port_plan.switch_marker();
    let owner = Identity::from_secret([201; 32])?;
    let restart = || -> crate::Result<Mesh> {
        let key = Identity::from_secret([202; 32])?;
        let mut mesh = Mesh::new(key, vec![pinned(&owner, marker)], MeshConfig::default())?;
        mesh.set_managed_member(owner.id)?;
        Ok(mesh)
    };
    let mut late = restart()?;
    for age in [600, 601, 100_000] {
        assert!(matches!(
            late.restore_directory(&saved, Duration::from_secs(age), office.now),
            Err(crate::Error::Expired)
        ));
    }
    for cut in 0..saved.len() {
        assert!(
            late.restore_directory(&saved[..cut], Duration::ZERO, office.now)
                .is_err()
                || cut == 5
        );
        late = restart()?;
    }
    office.a = restart()?;
    office
        .a
        .restore_directory(&saved, Duration::from_secs(500), office.now)?;
    assert!(
        office
            .a
            .restore_directory(&saved, Duration::ZERO, office.now)
            .is_err()
    );
    office.run(60);
    assert!(office.connected());
    office.run(45);
    assert_eq!(office.a.status(office.now).len(), 1);
    Ok(())
}

#[test]
fn paged_directory_is_atomic_over_encrypted_links() -> crate::Result<()> {
    use super::packet_destination;
    use std::collections::{BTreeMap, BTreeSet};
    let config = MeshConfig::default();
    let marker = config.port_plan.switch_marker();
    let contact = |id: &Identity| Contact {
        name: id.id.text(),
        card: id.contact(),
        endpoint: Some(marker),
        access: Access::Full,
        automatic: false,
        via: None,
        meet: None,
    };
    let root = Identity::from_secret([99; 32])?;
    let mut used = BTreeSet::from([config.address_plan.ipv4_of(root.id)]);
    let mut nodes = BTreeMap::new();
    let mut contacts = Vec::new();
    for n in 1..=98 {
        let key = Identity::from_secret([n; 32])?;
        if !used.insert(config.address_plan.ipv4_of(key.id)) {
            continue;
        }
        contacts.push(contact(&key));
        let mut node = Mesh::new(key, vec![contact(&root)], config.clone())?;
        node.set_managed_member(root.id)?;
        nodes.insert(node.id(), node);
        if nodes.len() == 66 {
            break;
        }
    }
    assert_eq!(nodes.len(), 66);
    let mut owner = Mesh::new(root, contacts, config)?;
    owner.set_managed_owner()?;
    let start = Instant::now();
    for hello in owner.tick(start) {
        let node = nodes.get_mut(&packet_destination(&hello.1)?).unwrap();
        let Action::Send(reply) = node.receive(marker, &hello.1, start)? else {
            panic!()
        };
        owner.receive(marker, &reply.1, start)?;
    }
    for node in nodes.values_mut() {
        let hello = node.tick(start).remove(0);
        let Action::Send(reply) = owner.receive(marker, &hello.1, start)? else {
            panic!()
        };
        node.receive(marker, &reply.1, start)?;
    }
    let now = start + Duration::from_secs(1);
    for packet in owner.tick(now) {
        nodes
            .get_mut(&packet_destination(&packet.1)?)
            .unwrap()
            .receive(marker, &packet.1, now)?;
    }
    for node in nodes.values_mut() {
        for packet in node.tick(now) {
            owner.receive(marker, &packet.1, now)?;
        }
    }
    let target = nodes.values_mut().next().unwrap();
    target.set_on_demand(true);
    let mut pages = vec![];
    let mut invalid = vec![0; 17 + 31 * 33];
    invalid[8..10].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(
        target
            .roster_page(owner.id(), &invalid, [1; 8], true, now)
            .is_err()
    );
    assert!(target.pending_roster.is_none());
    invalid[8..10].copy_from_slice(&65u16.to_be_bytes());
    assert!(
        target
            .roster_page(owner.id(), &invalid[..18], [1; 8], true, now)
            .is_err()
    );
    target.roster_page(owner.id(), &invalid, [1; 8], true, now)?;
    assert!(
        target
            .roster_page(owner.id(), &invalid, [1; 8], false, now)
            .is_err()
    );
    owner.refresh_roster(now, &mut pages);
    pages.retain(|p| packet_destination(&p.1).ok() == Some(target.id()));
    assert_eq!(pages.len(), 3);
    for packet in pages.iter().skip(1).rev() {
        target.receive(marker, &packet.1, now)?;
        assert_eq!(target.status(now).len(), 1);
        assert!(target.receive(marker, &packet.1, now).is_err());
    }
    let Action::Send(ack) = target.receive(marker, &pages[0].1, now)? else {
        panic!("snapshot ack missing")
    };
    owner.receive(marker, &ack.1, now)?;
    assert_eq!(target.status(now).len(), 66);
    // An overtaken snapshot of the same session never replaces a newer one.
    let session = super::Packet::parse(&pages[0].1)?.token;
    assert!(
        target
            .roster_page(owner.id(), &invalid, session, false, now)
            .is_err()
    );
    assert_eq!(target.peers.values().filter(|e| e.dormant).count(), 65);
    let wake = *target.peers.iter().find(|(_, e)| e.dormant).unwrap().0;
    assert!(
        target
            .receive_interest(wake, owner.id().as_bytes(), now)
            .is_err()
    );
    let super::ReceivedAction::Send(hint) = owner.interest(wake, target.id(), now)? else {
        panic!("missing connection hint")
    };
    target.receive(marker, &hint.1, now)?;
    assert!(!target.peers[&wake].dormant);
    target.request_peer(wake)?;
    assert_eq!(target.peers.values().filter(|e| e.dormant).count(), 64);

    let update = now + Duration::from_secs(4);
    let removed = owner
        .peers
        .keys()
        .copied()
        .find(|id| *id != target.id())
        .unwrap();
    owner.peers.remove(&removed);
    pages.clear();
    owner.refresh_roster(update, &mut pages);
    pages.retain(|p| packet_destination(&p.1).ok() == Some(target.id()));
    assert_eq!(pages.len(), 1);
    assert!(pages[0].1.len() < 128);
    let Action::Send(ack) = target.receive(marker, &pages[0].1, update)? else {
        panic!("delta ack missing")
    };
    owner.receive(marker, &ack.1, update)?;
    assert!(target.peer_status(removed, update).is_none());
    assert_eq!(target.status(update).len(), 65);

    let renewal = now + Duration::from_secs(8);
    pages.clear();
    owner.refresh_roster(renewal, &mut pages);
    pages.retain(|p| packet_destination(&p.1).ok() == Some(target.id()));
    assert_eq!(pages.len(), 1);
    assert!(pages[0].1.len() < 96);
    // Drop the renewal packet, then drop both repair acknowledgements.
    // Each round must find the target's actual base.
    for (seconds, expected) in [(12, 2), (16, 3)] {
        let repair = now + Duration::from_secs(seconds);
        pages.clear();
        owner.refresh_roster(repair, &mut pages);
        pages.retain(|p| packet_destination(&p.1).ok() == Some(target.id()));
        assert_eq!(pages.len(), expected);
        assert!(pages.iter().all(|packet| packet.1.len() < 96));
        let mut acks = 0;
        for packet in &pages {
            match target.receive(marker, &packet.1, repair) {
                Ok(Action::Send(_)) => acks += 1,
                Err(crate::Error::Denied) => {}
                _ => panic!("unexpected delta repair result"),
            }
        }
        assert_eq!(acks, 1);
        assert!(target.peer_status(removed, repair).is_none());
    }
    // The recipient's own grant is outside the delta format.
    let later = now + Duration::from_secs(20);
    owner
        .peers
        .get_mut(&target.id())
        .unwrap()
        .peer
        .contact
        .access = Access::Services;
    pages.clear();
    owner.refresh_roster(later, &mut pages);
    pages.retain(|p| packet_destination(&p.1).ok() == Some(target.id()));
    assert_eq!(pages.len(), 3);
    let first = pages
        .iter()
        .find(|p| packet_destination(&p.1).ok() == Some(target.id()))
        .unwrap();
    target.receive(marker, &first.1, later)?;
    // Replace an unfinished full view with a sparse projection crossing a page boundary.
    owner
        .peers
        .get_mut(&target.id())
        .unwrap()
        .peer
        .contact
        .access = Access::Full;
    let neighbours = owner
        .peers
        .keys()
        .copied()
        .filter(|id| *id != target.id())
        .take(32)
        .collect::<Vec<_>>();
    let mut graph = super::Interests::default();
    for &id in &neighbours {
        graph.connect(id, target.id())?;
    }
    owner.set_interests(Some(std::sync::Arc::new(graph)))?;
    let mut sparse = vec![];
    owner.refresh_roster(later, &mut sparse);
    sparse.retain(|p| packet_destination(&p.1).ok() == Some(target.id()));
    assert_eq!(sparse.len(), 2);
    target.receive(marker, &sparse[1].1, later)?;
    assert_eq!(target.status(later).len(), 65);
    let Action::Send(ack) = target.receive(marker, &sparse[0].1, later)? else {
        panic!("missing sparse ack")
    };
    owner.receive(marker, &ack.1, later)?;
    assert_eq!(target.status(later).len(), 33);
    assert!(neighbours.iter().all(|id| target.peers.contains_key(id)));
    // A change outside the projection must never enter this member's delta.
    let hidden = owner
        .peers
        .keys()
        .copied()
        .find(|id| *id != target.id() && !neighbours.contains(id))
        .unwrap();
    owner.peers.remove(&hidden);
    sparse.clear();
    let renewal = later + Duration::from_secs(4);
    owner.refresh_roster(renewal, &mut sparse);
    sparse.retain(|p| packet_destination(&p.1).ok() == Some(target.id()));
    assert_eq!(sparse.len(), 1);
    assert!(sparse[0].1.len() < 96);
    let Action::Send(ack) = target.receive(marker, &sparse[0].1, renewal)? else {
        panic!("missing sparse renewal acknowledgement")
    };
    owner.receive(marker, &ack.1, renewal)?;
    assert_eq!(target.status(renewal).len(), 33);
    // Changing a recipient's own grant requires a snapshot. The recipient
    // stays excluded and an incompatible neighbor is filtered by the new grant.
    let owner_id = owner.id();
    owner
        .peers
        .get_mut(&target.id())
        .unwrap()
        .peer
        .contact
        .access = Access::Services;
    owner
        .peers
        .get_mut(&neighbours[0])
        .unwrap()
        .peer
        .contact
        .access = Access::Packets;
    sparse.clear();
    let regrant = renewal + Duration::from_secs(4);
    owner.refresh_roster(regrant, &mut sparse);
    sparse.retain(|p| packet_destination(&p.1).ok() == Some(target.id()));
    assert_eq!(sparse.len(), 1);
    let Action::Send(ack) = target.receive(marker, &sparse[0].1, regrant)? else {
        panic!("missing grant change acknowledgement")
    };
    owner.receive(marker, &ack.1, regrant)?;
    assert_eq!(target.peers.len(), 32);
    assert!(!target.peers.contains_key(&target.id()));
    assert!(!target.peers.contains_key(&neighbours[0]));
    assert_eq!(
        target.peers[&owner_id].peer.contact.access,
        Access::Services
    );
    assert!(
        target
            .peers
            .values()
            .all(|entry| entry.peer.contact.access == Access::Services)
    );
    let later = regrant + Duration::from_secs(24);
    target.refresh_roster(later, &mut vec![]);
    assert_eq!(target.status(later).len(), 1);
    // Exercise more than one machine word of page indices. Only two live
    // transport endpoints are needed to authenticate the whole directory.
    let mut large = BTreeMap::new();
    for n in 1..=3000u128 {
        let key = Identity::derive_profile(&[7; 32], &n.to_be_bytes())?;
        if used.insert(key.id.ipv4(&AddressPlan::default())) {
            large.insert(key.id, key.public_key());
        }
        if large.len() == 2048 {
            break;
        }
    }
    assert_eq!(large.len(), 2048);
    large.insert(target.id(), owner.peer_public_key(target.id()).unwrap());
    owner.publication.queue_fixture(target.id(), large);
    let mut batch = vec![];
    for expected in [32, 64, 67] {
        owner.refresh_roster(later, &mut batch);
        assert_eq!(batch.len(), expected);
    }
    let first = batch.remove(0);
    for packet in batch.into_iter().rev() {
        target.receive(marker, &packet.1, later)?;
    }
    assert_eq!(target.status(later).len(), 1);
    assert!(matches!(
        target.receive(marker, &first.1, later)?,
        Action::Send(_)
    ));
    assert_eq!(target.status(later).len(), 2049);
    Ok(())
}

#[test]
fn a_farewell_ends_only_the_leaving_peers_sessions_at_once() -> crate::Result<()> {
    let mut office = Office::new(Duration::from_secs(600))?;
    office.run(20);
    let owner = office.owner.id();
    let revision = office.a.peer_path_revision(owner);
    let goodbye = office.owner.farewell(office.now);
    assert_eq!(goodbye.len(), 2);
    assert!(office.owner.farewell(office.now).is_empty());
    for packet in &goodbye {
        office.deliver(owner, packet.1.clone());
    }
    office.owner_up = false;
    for node in [&office.a, &office.b] {
        assert!(!node.is_peer_live(owner, office.now));
        assert!(matches!(
            node.directory_state(office.now),
            super::DirectoryState::Offline { .. }
        ));
        assert_eq!(node.meeting_peers(office.now).len(), 1);
    }
    assert_ne!(office.a.peer_path_revision(owner), revision);
    assert!(office.connected());
    // A replay after the owner returns cannot end its new session.
    office.owner_up = true;
    office.run(20);
    assert!(office.a.is_peer_live(owner, office.now));
    for packet in goodbye {
        office.deliver(owner, packet.1);
    }
    assert!(office.a.is_peer_live(owner, office.now));
    Ok(())
}

#[test]
fn a_direct_path_must_answer_after_the_relay_leg_closes() -> crate::Result<()> {
    for alive in [true, false] {
        let mut link = Direct::new()?;
        link.run(12);
        assert!(link.member.uses_shortcut(link.owner.id(), link.now));
        let revision = link.member.peer_path_revision(link.owner.id());
        link.relay = false;
        link.member.reset_meeting_leg(link.owner.id(), link.now);
        link.owner_up = alive;
        link.run_ticks(7);
        assert_eq!(link.member.is_peer_live(link.owner.id(), link.now), alive);
        assert_eq!(
            link.member.peer_path_revision(link.owner.id()) == revision,
            alive
        );
    }
    Ok(())
}

/// An owner and one member with both a relay leg and a direct path.
struct Direct {
    owner: Mesh,
    member: Mesh,
    now: Instant,
    owner_up: bool,
    relay: bool,
    /// Key renewals over the direct path.
    renewals: usize,
}

impl Direct {
    const OWNER: ([u8; 4], u16) = ([8, 8, 8, 8], 4001);
    const MEMBER: ([u8; 4], u16) = ([9, 9, 9, 9], 4002);

    fn new() -> crate::Result<Self> {
        let marker = MeshConfig::default().port_plan.switch_marker();
        let config = MeshConfig {
            offline_window: Duration::from_secs(600),
            relay: true,
            ..Default::default()
        };
        let (x, y) = (Identity::generate()?, Identity::generate()?);
        let (first, second) = (pinned(&x, marker), pinned(&y, marker));
        let mut owner = Mesh::new(x, vec![second], config)?;
        owner.set_managed_owner()?;
        let mut member = Mesh::new(y, vec![first], MeshConfig::default())?;
        member.set_managed_member(owner.id())?;
        let hints = |(ip, port): ([u8; 4], u16)| {
            let mut hints = [0; 12];
            hints[6..10].copy_from_slice(&ip);
            hints[10..].copy_from_slice(&port.to_be_bytes());
            hints
        };
        owner.set_udp_hints(hints(Self::OWNER));
        member.set_udp_hints(hints(Self::MEMBER));
        Ok(Self {
            owner,
            member,
            now: Instant::now(),
            owner_up: true,
            relay: true,
            renewals: 0,
        })
    }

    fn run(&mut self, seconds: u64) {
        for _ in 0..seconds * 5 {
            self.run_ticks(1);
        }
    }

    fn run_ticks(&mut self, ticks: u64) {
        for _ in 0..ticks {
            self.now += Duration::from_millis(200);
            if self.owner_up {
                for packet in self.owner.tick(self.now) {
                    self.deliver(true, packet);
                }
            }
            for packet in self.member.tick(self.now) {
                self.deliver(false, packet);
            }
        }
    }

    fn deliver(&mut self, from_owner: bool, super::Datagram(to, bytes): super::Datagram) {
        let marker = self.owner.config().port_plan.switch_marker();
        if !self.owner_up || (to == marker && !self.relay) {
            return;
        }
        self.renewals += usize::from(to != marker && bytes[36] == 0);
        let (node, source) = if from_owner {
            (&mut self.member, Self::OWNER)
        } else {
            (&mut self.owner, Self::MEMBER)
        };
        let source = if to == marker { marker } else { source.into() };
        if let Ok(Action::Send(reply)) = node.receive(source, &bytes, self.now) {
            self.deliver(!from_owner, reply);
        }
    }
}

/// Time until every pair of an owner and two members uses a direct path, with
/// independent tick phases and a delayed wire. Every path must then stay open
/// for `watch` without another handshake.
fn upgrade_time(
    seed: u64,
    delay: std::ops::Range<u64>,
    watch: Duration,
) -> crate::Result<Duration> {
    let office = Office::new(Duration::from_secs(600))?;
    let start = office.now;
    let marker = office.a.config().port_plan.switch_marker();
    let mut nodes = [office.owner, office.a, office.b];
    let ids = [0, 1, 2].map(|n: usize| nodes[n].id());
    let address = |n: usize| -> SocketAddr { ([8, 8, 8, n as u8 + 1], 4001).into() };
    for (n, node) in nodes.iter_mut().enumerate() {
        let mut hints = [0; 12];
        hints[6..10].copy_from_slice(&[8, 8, 8, n as u8 + 1]);
        hints[10..].copy_from_slice(&4001u16.to_be_bytes());
        node.set_udp_hints(hints);
    }
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut random = |range: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % range
    };
    let mut wire: Vec<(u64, usize, super::Datagram)> = Vec::new();
    let mut due = [random(200), random(200), random(200)];
    let delay = delay.start + random(delay.end - delay.start);
    let mut opened = None;
    for ms in 0..120_000 {
        let now = start + Duration::from_millis(ms);
        for (n, node) in nodes.iter_mut().enumerate() {
            if ms >= due[n] {
                due[n] = ms + 200 + random(10);
                for packet in node.tick(now) {
                    wire.push((ms + delay + random(5), n, packet));
                }
            }
        }
        let arrived: Vec<_> = wire.extract_if(.., |packet| packet.0 <= ms).collect();
        for (_, from, super::Datagram(to, bytes)) in arrived {
            let target = super::packet_destination(&bytes)?;
            assert!(
                opened.is_none_or(|at| ms < at + 2 * delay + 1000) || bytes[36] == 2,
                "seed {seed}: another handshake {delay} ms away, after {ms} ms"
            );
            let n = ids.iter().position(|id| *id == target).unwrap();
            // Members share no leg while the owner is up.
            if to == marker && from != 0 && n != 0 {
                continue;
            }
            let source = if to == marker { marker } else { address(from) };
            match nodes[n].receive(source, &bytes, now) {
                Ok(Action::Send(reply)) => wire.push((ms + delay + random(5), n, reply)),
                Ok(Action::Introduce(x, y)) => {
                    wire.push((ms + delay + random(5), n, x));
                    wire.push((ms + delay + random(5), n, y));
                }
                _ => {}
            }
        }
        let open = (0..3).all(|x| (0..3).all(|y| x == y || nodes[x].uses_shortcut(ids[y], now)));
        match opened {
            None if open => opened = Some(ms),
            None => {}
            Some(at) => assert!(open, "seed {seed}: lost a path opened after {at} ms"),
        }
        if let Some(at) = opened
            && Duration::from_millis(ms - at) >= watch
        {
            return Ok(Duration::from_millis(at));
        }
    }
    Err(crate::Error::Expired)
}

/// Two members whose IPv4 routers let nothing through, but who both have IPv6.
#[test]
fn ipv6_opens_a_direct_path_when_ipv4_cannot() -> crate::Result<()> {
    let office = Office::new(Duration::from_secs(600))?;
    let start = office.now;
    let marker = office.a.config().port_plan.switch_marker();
    let mut nodes = [office.owner, office.a, office.b];
    let ids = [0, 1, 2].map(|n: usize| nodes[n].id());
    let ipv6 = |n: usize| -> std::net::Ipv6Addr { [0x2a01, 0x4f8, n as u16, 0, 0, 0, 0, 1].into() };
    for (n, node) in nodes.iter_mut().enumerate() {
        let mut hints = [0; 12];
        hints[6..10].copy_from_slice(&[8, 8, 8, n as u8 + 1]);
        hints[10..].copy_from_slice(&4001u16.to_be_bytes());
        node.set_udp_hints(hints);
        // The owner has IPv4 only, so nobody may try IPv6 with it.
        node.set_udp_ipv6_hint((n > 0).then(|| (ipv6(n), 5001)));
    }
    let (mut wire, mut tried) = (std::collections::VecDeque::new(), [0, 0]);
    for step in 0..100 {
        let now = start + Duration::from_millis(step * 200);
        for (n, node) in nodes.iter_mut().enumerate() {
            wire.extend(node.tick(now).into_iter().map(|packet| (n, packet)));
        }
        while let Some((from, super::Datagram(to, bytes))) = wire.pop_front() {
            let target = super::packet_destination(&bytes)?;
            let n = ids.iter().position(|id| *id == target).unwrap();
            let source = if to == marker {
                if from != 0 && n != 0 {
                    continue;
                }
                marker
            } else if to.is_ipv6() {
                assert!(from != 0 && n != 0, "the owner has no IPv6");
                assert_eq!(to, (ipv6(n), 5001).into());
                tried[1] += 1;
                (ipv6(from), 5001).into()
            } else {
                tried[0] += 1;
                continue;
            };
            match nodes[n].receive(source, &bytes, now) {
                Ok(Action::Send(reply)) => wire.push_back((n, reply)),
                Ok(Action::Introduce(x, y)) => wire.extend([(n, x), (n, y)]),
                _ => {}
            }
        }
        if nodes[1].uses_shortcut(ids[2], now) && nodes[2].uses_shortcut(ids[1], now) {
            assert!(tried[0] > 0 && tried[1] > 0, "both families were tried");
            assert!(step <= 25, "within five seconds, took {step} steps");
            assert!(!nodes[1].uses_shortcut(ids[0], now));
            let endpoint = nodes[1].peer_status(ids[2], now).unwrap().endpoint;
            assert_eq!(endpoint, Some((ipv6(2), 5001).into()));
            // Withdrawing IPv6 does not disturb a path that is in use.
            nodes[1].set_udp_ipv6_hint(None);
            assert!(nodes[1].uses_shortcut(ids[2], now));
            return Ok(());
        }
    }
    panic!("no direct path over IPv6")
}

#[test]
fn direct_paths_open_promptly_whatever_the_timing() -> crate::Result<()> {
    let mut times = (1..=100)
        .map(|seed| upgrade_time(seed, 1..41, Duration::ZERO))
        .collect::<crate::Result<Vec<_>>>()?;
    times.sort();
    // Discovery through the owner, then a handshake on each direct path.
    assert!(times[99] < Duration::from_secs(3), "{:?}", times[99]);
    Ok(())
}

/// A slow answer must not make two peers restart each other's handshakes.
#[test]
fn direct_paths_open_and_stay_open_on_slow_links() -> crate::Result<()> {
    for (delay, limit) in [(150, 6), (300, 9), (500, 13), (650, 20)] {
        for seed in 1..=10 {
            let time = upgrade_time(seed, delay..delay + 50, Duration::from_secs(30))?;
            assert!(
                time < Duration::from_secs(limit),
                "seed {seed}: {time:?} at {delay} ms"
            );
        }
    }
    Ok(())
}

/// A peer that hears nothing for a moment asks again. The answers can cross
/// with its second question, and it may use either one.
#[test]
fn either_answer_connects_a_peer_that_asked_twice() -> crate::Result<()> {
    for used in 0..2 {
        let (mut left, mut right) = pair()?;
        let (a, b) = (left.id(), right.id());
        let start = Instant::now();
        let later = start + Duration::from_millis(400);
        let from = |port| -> SocketAddr { ([127, 0, 0, 1], port).into() };
        let hello = |node: &mut Mesh, now| node.tick(now).remove(0).1;
        let first = hello(&mut left, start);
        // The other peer's own attempt makes the left one retry early.
        let theirs = hello(&mut right, start);
        answer(&mut left, from(2), &theirs, start)?;
        let second = hello(&mut left, later);
        assert!(super::Packet::parse(&second)?.is_hello());
        let answers = [
            answer(&mut right, from(1), &first, later)?,
            answer(
                &mut right,
                from(1),
                &second,
                later + Duration::from_millis(250),
            )?,
        ];
        let now = later + Duration::from_millis(300);
        left.receive(from(2), &answers[used], now)?;
        let super::Datagram(_, ping) = left.tick(now).remove(0);
        assert!(!super::Packet::parse(&ping)?.is_hello());
        right.receive(from(1), &ping, now)?;
        assert!(right.peers[&a].link.selection(now).is_some());
        assert!(left.peers[&b].link.selection(now).is_some());
    }
    Ok(())
}

/// A firewall or radio wake-up can hold several handshake retries and release
/// them together. Answering a small burst of strictly newer initiations lets
/// the active attempt finish immediately without relaxing the sustained rate
/// limit or replay shelter.
#[test]
fn buffered_fresh_hello_burst_connects_without_extra_retry_and_still_caps_flood()
-> crate::Result<()> {
    let (mut left, mut right) = pair()?;
    let (a, b) = (left.id(), right.id());
    let start = Instant::now();
    let h1 = left.tick(start).remove(0).1;
    let h2 = left.tick(start + Duration::from_secs(3)).remove(0).1;
    let h3 = left.tick(start + Duration::from_secs(6)).remove(0).1;

    // All three queued retries arrive together at t = 7s; h3 is still active.
    let burst_at = start + Duration::from_secs(7);
    let _r1 = answer(&mut right, SRC, &h1, burst_at)?;
    let _r2 = answer(&mut right, SRC, &h2, burst_at)?;
    let r3 = answer(&mut right, SRC, &h3, burst_at)?;

    // A 4th fresh initiation in the same instant hits the leaky-bucket cap.
    let mut left_extra = left.tick(start + Duration::from_secs(9));
    let h4 = left_extra.remove(0).1;
    assert!(matches!(
        right.receive(SRC, &h4, burst_at),
        Err(crate::Error::Capacity)
    ));

    // Replays of h1..h3 remain blocked by SHELTER.
    assert!(right.receive(SRC, &h1, burst_at).is_err());
    assert!(right.receive(SRC, &h3, burst_at).is_err());

    // After SPACING (200ms), one fresh initiation token has refilled.
    let _r4 = answer(&mut right, SRC, &h4, burst_at + Duration::from_millis(200))?;

    // Meanwhile a second pair proves the 3rd reply in a burst establishes immediately.
    let (mut left2, mut right2) = pair()?;
    let (a2, b2) = (left2.id(), right2.id());
    let q1 = left2.tick(start).remove(0).1;
    let q2 = left2.tick(start + Duration::from_secs(3)).remove(0).1;
    let q3 = left2.tick(start + Duration::from_secs(6)).remove(0).1;
    let _ = answer(&mut right2, SRC, &q1, burst_at)?;
    let _ = answer(&mut right2, SRC, &q2, burst_at)?;
    let reply3 = answer(&mut right2, SRC, &q3, burst_at)?;
    left2.receive(DST, &reply3, burst_at)?;
    let ping = left2.tick(burst_at).remove(0).1;
    assert!(!super::Packet::parse(&ping)?.is_hello());
    right2.receive(SRC, &ping, burst_at)?;
    assert!(right2.peers[&a2].link.selection(burst_at).is_some());
    assert!(left2.peers[&b2].link.selection(burst_at).is_some());
    let _ = (a, b, r3);
    Ok(())
}

/// Keys are renewed after 270 seconds. The path stays the same, so nobody may
/// take it for lost, with or without a relay beside it.
#[test]
fn a_renewed_key_never_interrupts_the_direct_path() -> crate::Result<()> {
    for relay in [true, false] {
        let mut link = Direct::new()?;
        link.run(12);
        let (owner, member) = (link.owner.id(), link.member.id());
        let ends = |link: &Direct| {
            [
                link.owner.uses_shortcut(member, link.now),
                link.member.uses_shortcut(owner, link.now),
            ]
        };
        assert_eq!(ends(&link), [true; 2]);
        link.relay = relay;
        if !relay {
            link.member.reset_meeting_leg(owner, link.now);
            link.owner.reset_meeting_leg(member, link.now);
        }
        link.run(2);
        let revision = link.member.peer_path_revision(owner);
        let opened = link.renewals;
        for tick in 0..5 * 900 {
            link.run_ticks(1);
            assert_eq!(ends(&link), [true; 2], "relay {relay}, tick {tick}");
        }
        assert!(link.renewals >= opened + 6, "{}", link.renewals - opened);
        assert_eq!(link.member.peer_path_revision(owner), revision);
    }
    Ok(())
}

/// Traffic can be the first thing on a renewed session, before any heartbeat.
#[test]
fn data_on_a_renewed_session_keeps_the_direct_path() -> crate::Result<()> {
    let mut link = Direct::new()?;
    link.run(12);
    let (owner, member) = (link.owner.id(), link.member.id());
    let plan = link.owner.config().address_plan.clone();
    let mut packet = vec![0u8; 64];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&64u16.to_be_bytes());
    packet[12..16].copy_from_slice(&plan.ipv4_of(member).octets());
    packet[16..20].copy_from_slice(&plan.ipv4_of(owner).octets());
    for tick in 0..5 * 300 {
        link.now += Duration::from_millis(200);
        // The owner is silent until the member has sent data on its new keys.
        for datagram in link.member.tick(link.now) {
            link.deliver(false, datagram);
        }
        for datagram in link.member.transmit(Layer::Ip, &packet, link.now) {
            link.deliver(false, datagram);
        }
        for datagram in link.owner.tick(link.now) {
            link.deliver(true, datagram);
        }
        assert!(link.owner.uses_shortcut(member, link.now), "tick {tick}");
        assert!(link.member.uses_shortcut(owner, link.now), "tick {tick}");
    }
    Ok(())
}

/// A peer that restarted knows no session of ours. The direct path then has to
/// prove itself again, and traffic takes the relay until it has.
#[test]
fn a_restarted_peer_does_not_inherit_the_proof_of_the_direct_path() -> crate::Result<()> {
    let marker = MeshConfig::default().port_plan.switch_marker();
    let key = || Identity::from_secret([207; 32]);
    let owner_key = Identity::from_secret([208; 32])?;
    let (card, contact) = (pinned(&owner_key, marker), pinned(&key()?, marker));
    let config = MeshConfig {
        offline_window: Duration::from_secs(600),
        ..Default::default()
    };
    let hints = |(ip, port): ([u8; 4], u16)| {
        let mut hints = [0; 12];
        hints[6..10].copy_from_slice(&ip);
        hints[10..].copy_from_slice(&port.to_be_bytes());
        hints
    };
    let start = |card: &Contact| -> crate::Result<Mesh> {
        let mut member = Mesh::new(key()?, vec![card.clone()], MeshConfig::default())?;
        member.set_managed_member(card_id(&card.card).unwrap())?;
        member.set_udp_hints(hints(Direct::MEMBER));
        Ok(member)
    };
    let mut owner = Mesh::new(owner_key, vec![contact], config)?;
    owner.set_managed_owner()?;
    owner.set_udp_hints(hints(Direct::OWNER));
    let mut link = Direct {
        owner,
        member: start(&card)?,
        now: Instant::now(),
        owner_up: true,
        relay: true,
        renewals: 0,
    };
    link.run(12);
    let member = link.member.id();
    assert!(link.owner.uses_shortcut(member, link.now));
    link.member = start(&card)?;
    let mut doubted = false;
    for _ in 0..5 * 12 {
        link.run_ticks(1);
        doubted |= !link.owner.uses_shortcut(member, link.now);
        assert!(link.owner.is_peer_live(member, link.now));
    }
    assert!(doubted);
    assert!(link.owner.uses_shortcut(member, link.now));
    Ok(())
}

/// A provider renews its key, and a reply is the first thing on the new session.
#[test]
fn a_service_stays_reachable_while_its_key_is_renewed() -> crate::Result<()> {
    let (mut host, mut client) = pair()?;
    let start = Instant::now();
    let at = |t| start + Duration::from_secs(t);
    connect(&mut host, &mut client, start)?;
    let (from, to) = (host.id(), client.id());
    let addresses = (
        host.status(start)[0].endpoint.unwrap(),
        client.status(start)[0].endpoint.unwrap(),
    );
    host.share_service_with(Some(to), None)?;
    // Both sides keep each other alive until the renewal is due.
    for t in (1..=265).step_by(8).chain([265]) {
        for packet in host.tick(at(t)) {
            if let Action::Send(reply) = client.receive(addresses.1, &packet.1, at(t))? {
                host.receive(addresses.0, &reply.1, at(t))?;
            }
        }
        for packet in client.tick(at(t)) {
            let _ = host.receive(addresses.0, &packet.1, at(t));
        }
    }
    assert!(client.can_reach_service(from, at(270)));
    let hello = host.tick(at(271)).remove(0);
    assert_eq!(hello.1[36], 0);
    let Action::Send(answer) = client.receive(addresses.1, &hello.1, at(271))? else {
        panic!("missing answer")
    };
    host.receive(addresses.0, &answer.1, at(271))?;
    let reply = host.seal_service_reply(to, b"reply", at(271))?;
    client.receive(addresses.1, &reply.1, at(271))?;
    assert!(client.can_reach_service(from, at(271)));
    // The next heartbeat decides again.
    host.share_service_with(None, None)?;
    for packet in host.tick(at(272)) {
        client.receive(addresses.1, &packet.1, at(272))?;
    }
    assert!(!client.can_reach_service(from, at(272)));
    Ok(())
}

/// The list of 66 devices takes three pages. On a slow connection the member
/// has a tick or many between them.
#[test]
fn a_slow_connection_receives_the_whole_directory() -> crate::Result<()> {
    use super::packet_destination;
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    let config = MeshConfig::default();
    let marker = config.port_plan.switch_marker();
    let root = Identity::from_secret([99; 32])?;
    let mut used = BTreeSet::from([config.address_plan.ipv4_of(root.id)]);
    let mut nodes = BTreeMap::new();
    let mut contacts = Vec::new();
    for n in 1..=98 {
        let key = Identity::from_secret([n; 32])?;
        if nodes.len() == 66 || !used.insert(config.address_plan.ipv4_of(key.id)) {
            continue;
        }
        contacts.push(pinned(&key, marker));
        let mut node = Mesh::new(key, vec![pinned(&root, marker)], config.clone())?;
        node.set_managed_member(root.id)?;
        nodes.insert(node.id(), node);
    }
    assert_eq!(nodes.len(), 66);
    let mut owner = Mesh::new(root, contacts, config)?;
    owner.set_managed_owner()?;
    let target = *nodes.keys().next().unwrap();
    let mut wire = VecDeque::new();
    let mut now = Instant::now();
    // One packet per second reaches the target. The others get theirs at once.
    for tick in 0..5 * 60 {
        now += Duration::from_millis(200);
        let mut queue: VecDeque<_> = owner.tick(now).into_iter().map(|p| (true, p.1)).collect();
        for node in nodes.values_mut() {
            queue.extend(node.tick(now).into_iter().map(|p| (false, p.1)));
        }
        while let Some((from_owner, bytes)) = queue.pop_front() {
            let to = packet_destination(&bytes)?;
            if to == target {
                wire.push_back(bytes);
                continue;
            }
            let node = if from_owner {
                nodes.get_mut(&to).unwrap()
            } else {
                &mut owner
            };
            if let Ok(Action::Send(reply)) = node.receive(marker, &bytes, now) {
                queue.push_back((!from_owner, reply.1));
            }
        }
        if tick % 5 == 0
            && let Some(bytes) = wire.pop_front()
            && let Ok(Action::Send(reply)) =
                nodes.get_mut(&target).unwrap().receive(marker, &bytes, now)
            && let Ok(Action::Send(more)) = owner.receive(marker, &reply.1, now)
        {
            wire.push_back(more.1);
        }
        if nodes[&target].status(now).len() == 66 {
            return Ok(());
        }
    }
    panic!(
        "the list never arrived: {:?}",
        nodes[&target].directory_state(now)
    );
}

/// The owner forgets a member with its goodbye. What it relays has to come first.
#[test]
fn everybody_hears_the_goodbye_of_a_member() -> crate::Result<()> {
    for leaver in [0, 1] {
        let mut office = Office::new(Duration::from_secs(600))?;
        office.run(20);
        assert!(office.connected());
        let (a, b) = (office.a.id(), office.b.id());
        let (node, gone) = if leaver == 0 {
            (&mut office.a, a)
        } else {
            (&mut office.b, b)
        };
        let marker = MeshConfig::default().port_plan.switch_marker();
        for packet in node.farewell(office.now) {
            if let Action::Send(relayed) = office.owner.receive(marker, &packet.1, office.now)? {
                let other = if leaver == 0 {
                    &mut office.b
                } else {
                    &mut office.a
                };
                other.receive(marker, &relayed.1, office.now)?;
            }
        }
        let other = if leaver == 0 { &office.b } else { &office.a };
        assert!(!other.is_peer_live(gone, office.now));
        assert!(!office.owner.is_peer_live(gone, office.now));
    }
    Ok(())
}

/// A meeting point has room for a limited number of connections, and an owner
/// that returns needs some. A direct path needs none.
#[test]
fn members_open_rooms_only_without_a_direct_path() -> crate::Result<()> {
    let office = Office::new(Duration::from_secs(600))?;
    let marker = office.a.config().port_plan.switch_marker();
    let mut now = office.now;
    let mut nodes = [office.owner, office.a, office.b];
    let ids = [0, 1, 2].map(|n: usize| nodes[n].id());
    let address = |n: usize| -> SocketAddr { ([8, 8, 8, n as u8 + 1], 4001).into() };
    for (n, node) in nodes.iter_mut().enumerate() {
        let mut hints = [0; 12];
        hints[6..10].copy_from_slice(&[8, 8, 8, n as u8 + 1]);
        hints[10..].copy_from_slice(&4001u16.to_be_bytes());
        node.set_udp_hints(hints);
    }
    let mut run = |nodes: &mut [Mesh; 3], seconds: u64, up: usize, direct: bool| {
        for _ in 0..seconds * 5 {
            now += Duration::from_millis(200);
            let mut queue = Vec::new();
            for (n, node) in nodes.iter_mut().enumerate().skip(up) {
                queue.extend(node.tick(now).into_iter().map(|packet| (n, packet)));
            }
            while let Some((from, super::Datagram(to, bytes))) = queue.pop() {
                let target = super::packet_destination(&bytes).unwrap();
                let n = ids.iter().position(|id| *id == target).unwrap();
                let relayed = to == marker;
                // Members share no leg here, and the owner may be away.
                if n < up || (relayed && from != 0 && n != 0) || (!relayed && !direct) {
                    continue;
                }
                let source = if relayed { marker } else { address(from) };
                match nodes[n].receive(source, &bytes, now) {
                    Ok(Action::Send(reply)) => queue.push((n, reply)),
                    Ok(Action::Introduce(x, y)) => queue.extend([(n, x), (n, y)]),
                    _ => {}
                }
            }
        }
        now
    };
    let now = run(&mut nodes, 30, 0, true);
    assert!(nodes[1].uses_shortcut(ids[2], now) && nodes[2].uses_shortcut(ids[1], now));
    let now = run(&mut nodes, 40, 1, true);
    for (n, other) in [(1, 2), (2, 1)] {
        assert!(nodes[n].owner_offline(now));
        assert!(nodes[n].is_peer_live(ids[other], now));
        assert!(nodes[n].meeting_peers(now).is_empty());
    }
    let now = run(&mut nodes, 10, 1, false);
    for (n, other) in [(1, 2), (2, 1)] {
        assert_eq!(nodes[n].meeting_peers(now), [ids[other]]);
    }
    Ok(())
}

/// Channels that are open belong to the access that the owner gave.
#[cfg(feature = "channel")]
#[test]
fn a_member_that_loses_service_access_loses_its_channels() -> crate::Result<()> {
    use crate::channel::AppScope;
    let scope = AppScope::from_wire_tag(9)?;
    for (access, kept) in [
        (Access::Full, true),
        (Access::Services, true),
        (Access::Packets, false),
    ] {
        let mut office = Office::new(Duration::from_secs(600))?;
        office.run(20);
        let marker = MeshConfig::default().port_plan.switch_marker();
        let (a, b) = (office.a.id(), office.b.id());
        for id in [a, b] {
            office.owner.grant_app_scope(id, scope)?;
        }
        let revision = |office: &Office, id| office.owner.peer_path_revision(id);
        let before = [a, b].map(|id| revision(&office, id));
        let keys = [201u8, 202, 203].map(|n| Identity::from_secret([n; 32]));
        let [owner, first, second] = keys;
        let mut roster = vec![pinned(&first?, marker), pinned(&second?, marker)];
        roster[0].access = access;
        let config = office.owner.config().clone();
        office
            .owner
            .replace_members(Mesh::new(owner?, roster, config)?)?;
        assert_eq!(office.owner.has_app_scope(a, scope), kept, "{access:?}");
        assert_eq!(revision(&office, a) == before[0], kept, "{access:?}");
        // Nothing changes for the others, and everybody stays connected.
        assert!(office.owner.has_app_scope(b, scope));
        assert_eq!(revision(&office, b), before[1]);
        assert!(office.owner.is_peer_live(a, office.now));
    }
    Ok(())
}

/// An attempt that nobody answered must not keep a peer from renewing its path
/// once the other one is back and has forgotten the session.
#[test]
fn an_unanswered_attempt_does_not_leave_a_returning_peer_deaf() -> crate::Result<()> {
    let (mut left, mut right) = pair()?;
    let start = Instant::now();
    connect(&mut left, &mut right, start)?;
    // The left one is away. What the right one sends meanwhile is lost.
    let back = start + Duration::from_secs(31);
    assert!(right.tick(back).iter().any(|packet| packet.1[36] == 0));
    left.reset_peer_path_at(right.id(), back);
    for step in 1..=50 {
        let now = back + Duration::from_millis(step * 200);
        for packet in left.tick(now) {
            if let Ok(Action::Send(reply)) = right.receive(SRC, &packet.1, now) {
                left.receive(DST, &reply.1, now)?;
            }
        }
        for packet in right.tick(now) {
            if let Ok(Action::Send(reply)) = left.receive(DST, &packet.1, now) {
                right.receive(SRC, &reply.1, now)?;
            }
        }
    }
    let now = back + Duration::from_secs(10);
    assert!(right.is_peer_live(left.id(), now));
    assert!(left.is_peer_live(right.id(), now));
    Ok(())
}

/// Two devices whose IDs lead to the same virtual IPv4 address.
fn twins() -> crate::Result<[Identity; 2]> {
    let plan = AddressPlan::default();
    let mut seen = std::collections::HashMap::new();
    for seed in 0u32.. {
        let mut secret = [77; 32];
        secret[..4].copy_from_slice(&seed.to_be_bytes());
        let device = Identity::from_secret(secret)?;
        if let Some(other) = seen.insert(plan.ipv4_of(device.id), secret) {
            return Ok([Identity::from_secret(other)?, device]);
        }
    }
    unreachable!("there are only 65,024 addresses")
}

/// In a network of a few hundred devices some share an address. That only matters
/// if both can send packets.
#[test]
fn devices_with_the_same_address_can_all_use_services() -> crate::Result<()> {
    use Access::{Full, Packets, Services};
    let plan = AddressPlan::default();
    let [first, second] = twins()?;
    let (a, b, owner) = (first.id, second.id, Identity::from_secret([78; 32])?);
    let cards = [&first, &second].map(|device| pinned(device, DST));
    let roster = |access: [Access; 2]| -> Vec<Contact> {
        let both = cards.iter().cloned().zip(access);
        both.map(|(card, access)| Contact { access, ..card })
            .collect()
    };
    let secret = [78; 32];
    let mesh = |access| {
        let owner = Identity::from_secret(secret)?;
        Mesh::new(owner, roster(access), MeshConfig::default())
    };
    for (access, works) in [
        ([Services, Services], true),
        ([Full, Services], true),
        ([Services, Packets], true),
        ([Full, Packets], false),
    ] {
        assert_eq!(mesh(access).is_ok(), works, "{access:?}");
    }
    // A device has its own address, unless the other one only uses services.
    for (access, works) in [(Services, true), (Full, false)] {
        let [own, other] = twins()?;
        let contact = Contact {
            access,
            ..pinned(&other, DST)
        };
        let alone = Mesh::new(own, vec![contact], MeshConfig::default());
        assert_eq!(alone.is_ok(), works, "{access:?}");
    }

    // Who gets the address of whom, whatever happens to the other one.
    let address = plan.ipv4_of(a);
    let mut node = mesh([Full, Services])?;
    // Nobody takes the address of one for that of the other.
    let shown = |id| node.peer_status(id, Instant::now()).unwrap().address;
    assert_eq!((shown(a), shown(b)), (Some(address.to_string()), None));
    assert_eq!(node.addresses.ipv4.get(&address), Some(&a));
    let [_, services] = roster([Full, Services]).try_into().unwrap();
    let packets = Contact {
        access: Full,
        ..services.clone()
    };
    assert!(node.upsert_contact(packets.clone()).is_err());
    assert_eq!(node.peers[&b].peer.contact, services, "nothing has changed");
    assert!(node.remove_contact(b)?);
    assert_eq!(node.addresses.ipv4.get(&address), Some(&a));
    assert!(node.upsert_contact(packets.clone()).is_err());
    node.upsert_contact(services)?;
    assert!(node.remove_contact(a)?);
    assert!(!node.addresses.ipv4.contains_key(&address));
    node.upsert_contact(packets)?;
    assert_eq!(node.addresses.ipv4.get(&address), Some(&b));
    node.rebuild_address_indexes();
    assert_eq!(node.addresses.ipv4.get(&address), Some(&b));
    assert_eq!(
        node.addresses.ipv4.get(&plan.ipv4_of(owner.id)),
        Some(&owner.id)
    );
    Ok(())
}

/// A member learns from the owner of two others that share an address, or that one
/// shares its own.
#[test]
fn a_list_with_the_same_address_twice_is_fine_for_services() -> crate::Result<()> {
    for (own, others) in [(3usize, [1usize, 2]), (1, [2, 3])] {
        for (access, works) in [(Access::Services, true), (Access::Full, false)] {
            let [first, second] = twins()?;
            let third = Identity::from_secret([79; 32])?;
            let devices = [Identity::from_secret([78; 32])?, first, second, third];
            let marker = MeshConfig::default().port_plan.switch_marker();
            // Zero stands for full access, and one for services only.
            let code = u8::from(access == Access::Services);
            let mut list = vec![code];
            for n in others {
                list.push(code);
                list.extend(devices[n].public_key());
            }
            let owner = pinned(&devices[0], marker);
            let id = devices[0].id;
            let member = devices.into_iter().nth(own).unwrap();
            let mut node = Mesh::new(member, vec![owner], MeshConfig::default())?;
            node.set_managed_member(id)?;
            let done = node.roster(id, &list, Duration::from_secs(60), Instant::now());
            assert_eq!(done.is_ok(), works, "{own} {access:?}: {done:?}");
        }
    }
    Ok(())
}

#[test]
fn received_directory_delta_work_depends_on_changed_contacts() -> crate::Result<()> {
    use super::members::DELTA_CONTACT_VISITS;
    let mut office = Office::new(Duration::from_secs(600))?;
    office.run(20);
    assert!(office.connected());
    let owner = office.owner.id();
    let stable = office.b.id();
    let revision = office.a.peer_path_revision(stable);
    let now = office.now;
    let keys = (0..510u64)
        .map(|n| {
            let mut secret = [81; 32];
            secret[..8].copy_from_slice(&n.to_be_bytes());
            Identity::from_secret(secret)
        })
        .collect::<crate::Result<Vec<_>>>()?;
    for size in [64, 128, 256, 512] {
        let mut roster = vec![0, 0];
        roster.extend(office.a.peer_public_key(stable).unwrap());
        for key in &keys[..size - 2] {
            roster.push(1);
            roster.extend(key.public_key());
        }
        office
            .a
            .roster(owner, &roster, Duration::from_secs(600), now)?;
        office.a.publication.current = Some([1; 8]);
        assert_eq!(office.a.peers.len(), size);
        let revoked = &keys[size - 3];
        let mut delta = vec![1; 8];
        delta.extend([2; 8]);
        delta.push(3);
        delta.extend(revoked.public_key());

        let mut invalid = delta.clone();
        invalid.push(0);
        invalid.extend(office.a.peer_public_key(owner).unwrap());
        assert!(office.a.receive_delta(owner, &invalid, now).is_err());
        assert_eq!(office.a.publication.current, Some([1; 8]));
        assert_eq!(office.a.peers.len(), size);
        assert!(office.a.peers.contains_key(&revoked.id));

        office.a.receive_delta(owner, &delta, now)?;
        // Read the owner's role, look up the removed peer, and commit its removal.
        assert_eq!(DELTA_CONTACT_VISITS.get(), 3);
        assert_eq!(office.a.peers.len(), size - 1);
        assert!(!office.a.active_peers.contains(&revoked.id));
        assert!(!office.a.peers.contains_key(&revoked.id));
        assert_eq!(office.a.peer_path_revision(stable), revision);
        assert!(office.a.is_peer_live(stable, now));
        assert!(office.a.receive_delta(owner, &delta, now).is_err());
        assert_eq!(office.a.publication.current, Some([2; 8]));
    }
    Ok(())
}

#[test]
fn received_directory_delta_preflights_the_final_address_owners() -> crate::Result<()> {
    let plan = AddressPlan::default();
    let now = Instant::now();
    let [a, b] = twins()?;
    let address = plan.ipv4_of(a.id);
    let local = Identity::from_secret([79; 32])?;
    let owner = Identity::from_secret([78; 32])?;
    let mut member = Mesh::new(local, vec![pinned(&owner, DST)], MeshConfig::default())?;
    member.set_managed_member(owner.id)?;
    let mut roster = vec![0, 0];
    roster.extend(a.public_key());
    roster.push(1);
    roster.extend(b.public_key());
    member.roster(owner.id, &roster, Duration::ZERO, now)?;
    member.publication.current = Some([1; 8]);
    let mut delta = vec![1; 8];
    delta.extend([2; 8]);
    delta.push(0);
    delta.extend(b.public_key());
    assert!(member.receive_delta(owner.id, &delta, now).is_err());
    assert_eq!(member.addresses.ipv4.get(&address), Some(&a.id));
    assert_eq!(member.peer_access(b.id), Some(Access::Services));
    delta.push(3);
    delta.extend(a.public_key());
    member.receive_delta(owner.id, &delta, now)?;
    assert_eq!(member.addresses.ipv4.get(&address), Some(&b.id));
    assert_eq!(member.addresses.mac.get(&plan.mac_of(b.id)), Some(&b.id));
    assert_eq!(member.peer_access(a.id), None);
    assert_eq!(member.peer_access(b.id), Some(Access::Full));
    let mut expired = vec![2; 8];
    expired.extend([3; 8]);
    expired.push(3);
    expired.extend(b.public_key());
    assert!(
        member
            .receive_delta(owner.id, &expired, now + Duration::from_secs(24))
            .is_err()
    );
    assert_eq!(member.peer_access(b.id), Some(Access::Full));

    for owner_claims_address in [false, true] {
        let [colliding, proposed] = twins()?;
        let alternate = Identity::from_secret([78; 32])?;
        let (owner, local) = if owner_claims_address {
            (colliding, alternate)
        } else {
            (alternate, colliding)
        };
        let mut member = Mesh::new(local, vec![pinned(&owner, DST)], MeshConfig::default())?;
        member.set_managed_member(owner.id)?;
        member.roster(owner.id, &[0], Duration::ZERO, now)?;
        member.publication.current = Some([1; 8]);
        let mut delta = vec![1; 8];
        delta.extend([2; 8]);
        delta.push(0);
        delta.extend(proposed.public_key());
        assert!(member.receive_delta(owner.id, &delta, now).is_err());
        assert_eq!(member.publication.current, Some([1; 8]));
        assert_eq!(member.peers.len(), 1);
    }
    Ok(())
}

#[cfg(feature = "channel")]
#[test]
fn caller_owned_channel_routes_preserve_selection_and_scope() -> crate::Result<()> {
    use super::{ChannelRoute, DATAGRAM, ReceivedAction, carrier_address};
    use crate::channel::AppScope;
    let mut link = Direct::new()?;
    link.run(12);
    let (from, to, now) = (link.owner.id(), link.member.id(), link.now);
    assert!(link.owner.uses_shortcut(to, now));
    let marker = MeshConfig::default().port_plan.switch_marker();
    let scope = AppScope::try_new(9).ok_or(crate::Error::State)?;
    let other = AppScope::try_new(11).ok_or(crate::Error::State)?;
    link.owner.grant_app_scope(to, scope)?;
    link.member.grant_app_scope(from, scope)?;
    let mut wire = [0; DATAGRAM];
    let mut received = Vec::with_capacity(DATAGRAM);
    for route in [
        ChannelRoute::Primary,
        ChannelRoute::Automatic,
        ChannelRoute::Carrier,
    ] {
        let frame = b"route selection";
        assert!(matches!(
            link.owner
                .channel_route_into(to, other, frame, now, route, &mut wire),
            Err(crate::Error::Denied)
        ));
        let (address, revision, len) = link
            .owner
            .channel_route_into(to, scope, frame, now, route, &mut wire)?;
        assert_eq!(Some(revision), link.owner.peer_path_revision(to));
        let action = match route {
            ChannelRoute::Carrier => {
                assert_eq!(address, carrier_address(to));
                link.member
                    .receive_carried_into(&wire[..len], now, &mut received)?
            }
            ChannelRoute::Primary => {
                assert_eq!(address, marker);
                link.member
                    .receive_into(marker, &wire[..len], now, &mut received)?
            }
            ChannelRoute::Automatic => {
                assert_eq!(address, SocketAddr::from(Direct::MEMBER));
                link.member.receive_into(
                    SocketAddr::from(Direct::OWNER),
                    &wire[..len],
                    now,
                    &mut received,
                )?
            }
        };
        assert!(
            matches!(action, ReceivedAction::Channel {from: sender, scope: grant, ..} if sender == from && grant == scope)
        );
        assert_eq!(received, frame);
    }
    Ok(())
}

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::{Access, Action, Contact, DirectCheck, Layer, Mesh};
use crate::config::{AddressPlan, Ipv4Cidr, MeshConfig, PortPlan};
use crate::identity::Identity;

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
                .roster(owner.id(), &expanded, Instant::now())
                .is_err()
        );
        assert!(member.roster(owner.id(), &[0], Instant::now()).is_err());
        assert_eq!(member.status(Instant::now()).len(), 1);
    }
    owner.set_udp_hints([192, 168, 1, 9, 32, 0, 11, 12, 13, 14, 42, 0]);
    member.set_udp_hints([0, 0, 0, 0, 0, 0, 21, 22, 23, 24, 52, 0]);
    let start = Instant::now();
    let owner_wan: SocketAddr = ([11, 12, 13, 14], 42 * 256).into();
    let member_wan: SocketAddr = ([21, 22, 23, 24], 52 * 256).into();
    let delayed = std::cell::RefCell::new(Vec::new());
    let traffic = |sender: &mut Mesh,
                   receiver: &mut Mesh,
                   src: SocketAddr,
                   dest: SocketAddr,
                   when: Instant,
                   udp: bool,
                   relay: bool| {
        let mut direct_sent = false;
        for packet in sender.tick(when) {
            if packet.0 != marker && udp && !direct_only && when < start + Duration::from_secs(20) {
                // A separate OFFER follows the heartbeat on this tick.
                if direct_sent {
                    delayed.borrow_mut().push((src, packet.1));
                    continue;
                }
                direct_sent = true;
            }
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
                assert_eq!(reply.0, from);
                sender.receive(to, &reply.1, when).unwrap();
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
    if !direct_only {
        let when = start + Duration::from_secs(19);
        assert!(
            owner.peers[&member.id()]
                .shortcut
                .as_ref()
                .unwrap()
                .live(when)
        );
        assert!(!delayed.borrow().is_empty());
        check(&mut owner, &mut member, when, marker, marker);
        for (src, body) in delayed.borrow_mut().drain(..) {
            let dest = if src == owner_wan {
                &mut member
            } else {
                &mut owner
            };
            dest.receive(src, &body, when).unwrap();
        }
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
        super::AGREEMENT,
        super::DIRECTORY_PAGE,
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

#[test]
fn session_offers_are_authenticated_immutable_and_optional_for_legacy() -> crate::Result<()> {
    use crate::compat::{Offer, Protocol};
    let a = Identity::from_secret([101; 32])?;
    let b = Identity::from_secret([102; 32])?;
    let src: SocketAddr = ([192, 0, 2, 11], 4101).into();
    let dst: SocketAddr = ([192, 0, 2, 12], 4102).into();
    let contact = |peer: &Identity, endpoint| Contact {
        name: peer.id.text(),
        card: peer.contact(),
        endpoint: Some(endpoint),
        via: None,
        meet: None,
        automatic: false,
        access: Access::Full,
    };
    let peer = contact(&a, src);
    let mut left = Mesh::new(a, vec![contact(&b, dst)], MeshConfig::default())?;
    let mut right = Mesh::new(b, vec![peer], MeshConfig::default())?;
    right.require_negotiation(true);
    let now = Instant::now();
    {
        let (sender, receiver, from, to) = (&mut left, &mut right, src, dst);
        let hello = sender.tick(now).remove(0);
        let Action::Send(reply) = receiver.receive(from, &hello.1, now)? else {
            panic!()
        };
        sender.receive(to, &reply.1, now)?;
    }
    let hello = right.tick(now).remove(0);
    let Action::Send(reply) = left.receive(dst, &hello.1, now)? else {
        panic!()
    };
    right.receive(src, &reply.1, now)?;
    let packets = left.tick(now);
    let normal = right.tick(now);
    left.receive(dst, &normal[0].1, now)?;
    assert!(left.status(now)[0].online);
    assert!(left.status(now)[0].negotiated.is_none());
    right.receive(src, &packets[0].1, now)?;
    assert!(!right.status(now)[0].online);
    let mut corrupt = packets[1].1.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(right.receive(src, &corrupt, now).is_err());
    assert!(!right.status(now)[0].online);
    right.receive(src, &packets[1].1, now)?;
    assert!(right.status(now)[0].online);
    assert_eq!(
        right.status(now)[0]
            .negotiated
            .unwrap()
            .version(Protocol::Mesh),
        Some(4)
    );
    assert!(right.receive(src, &packets[1].1, now).is_err());
    let mut incompatible = Offer::default().with(Protocol::Mesh, true)?.encode();
    incompatible[6] = 16;
    let changed = left.envelope(right.id(), super::AGREEMENT, &incompatible, now)?;
    assert!(right.receive(src, &changed.1, now).is_err());
    assert!(!right.status(now)[0].online);
    assert!(right.seal_service_request(left.id(), b"test", now).is_err());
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
        member.roster(owner.id, &full, now).unwrap();
        assert!(!member.has_app_scope(learned.id, scope));
        member.grant_app_scope(learned.id, scope).unwrap();
        match case {
            0 => {
                member.roster(owner.id, &[0], now).unwrap();
            }
            1 => member.reset_peer_path_at(owner.id, now),
            _ => member.refresh_roster(now + Duration::from_secs(25), &mut Vec::new()),
        }
        assert!(!member.has_app_scope(learned.id, scope));
    }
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
    let mut invalid = vec![0; 13 + 31 * 33];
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
            .roster_page(owner.id(), &invalid[..14], [1; 8], true, now)
            .is_err()
    );
    target.roster_page(owner.id(), &invalid, [1; 8], true, now)?;
    assert!(
        target
            .roster_page(owner.id(), &invalid, [1; 8], false, now)
            .is_err()
    );
    invalid[11] = 1;
    assert!(
        target
            .roster_page(owner.id(), &invalid, [2; 8], false, now)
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
    assert_eq!(target.peers.values().filter(|e| e.dormant).count(), 65);
    let wake = *target.peers.iter().find(|(_, e)| e.dormant).unwrap().0;
    assert!(
        target
            .receive_interest(wake, owner.id().as_bytes(), now)
            .is_err()
    );
    let Action::Send(hint) = owner.interest(wake, target.id(), now)? else {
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
    // Drop the renewal. No acknowledgement means the next publication must be full.
    let later = now + Duration::from_secs(12);
    pages.clear();
    owner.refresh_roster(later, &mut pages);
    assert_eq!(
        pages
            .iter()
            .filter(|p| packet_destination(&p.1).ok() == Some(target.id()))
            .count(),
        3
    );
    let first = pages
        .iter()
        .find(|p| packet_destination(&p.1).ok() == Some(target.id()))
        .unwrap();
    target.receive(marker, &first.1, later)?;
    // Replace an unfinished full view with a sparse projection crossing a page boundary.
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
    let later = renewal + Duration::from_secs(24);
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

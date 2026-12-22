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
    for t in 12..25 {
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

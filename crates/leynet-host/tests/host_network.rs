//! End-to-end live `Host` tests covering managed groups, custom AddressPlan/PortPlan,
//! multi-app `app_domain` isolation, direct-UDP upgrade, custom `PacketDevice`,
//! `LNC1` reliable channels, and optional `psk-gateway` `LNS1` service RPCs.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use leynet_host::channel::{AppScope, ChannelEvent, ChannelProfile, ChannelSession};
use leynet_host::config::{AddressPlan, PortPlan, app_domain_from_namespace};
use leynet_host::identity::Identity;
use leynet_host::meeting::{Limits, Server, Switch};
use leynet_host::mesh::{Access, Contact, Layer};
use leynet_host::rendezvous::SelectorPolicy;
use leynet_host::{
    ChannelInbound, Error, Fence, Host, HostConfig, LocalIpProvider, Options, PacketDevice,
    Profiles, Result, claim_invite,
};

const PURPOSE_NETWORK: u8 = 2;

fn poll<T>(mut f: impl FnMut() -> Result<Option<T>>) -> Result<T> {
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        if let Some(value) = f()? {
            return Ok(value);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(Error::Unavailable)
}

fn ip_packet(a: &Host, b: &Host) -> Result<Vec<u8>> {
    let mut data = vec![0u8; 1280];
    data[0] = 0x45;
    data[2..4].copy_from_slice(&1280u16.to_be_bytes());
    let src: Ipv4Addr = a.snapshot()?.address.parse().map_err(|_| Error::State)?;
    let dst: Ipv4Addr = b.snapshot()?.address.parse().map_err(|_| Error::State)?;
    data[12..16].copy_from_slice(&src.octets());
    data[16..20].copy_from_slice(&dst.octets());
    Ok(data)
}

fn enroll_member(
    owner: &mut Host,
    ep: &str,
    code: String,
    member_key: u8,
    config: HostConfig,
) -> Result<(Host, Profiles)> {
    let meeting = ep.to_owned();
    let handle = thread::spawn(move || {
        let mut host = Host::with_config([member_key; 32], vec![], config)?;
        let mut stored = None;
        let snap =
            host.join_managed_network(meeting, code, PURPOSE_NETWORK, "Shared network", |p| {
                stored = Some(Profiles::decode(&p.encode()?)?);
                Ok(())
            })?;
        assert_eq!(snap.owner, Some(false));
        assert!(!snap.inviting);
        Ok::<_, Error>((host, stored.ok_or(Error::State)?))
    });
    poll(|| {
        let (_, done) = owner.poll_member_invite(|_| Ok(()))?;
        Ok(done.then_some(()))
    })?;
    handle.join().map_err(|_| Error::State)?
}

struct FixedIp(Option<Ipv4Addr>);
impl LocalIpProvider for FixedIp {
    fn local_ipv4(&self) -> Option<Ipv4Addr> {
        self.0
    }
}

#[test]
fn managed_group_enrollment_unicast_broadcast_revocation_and_custom_subnet() -> Result<()> {
    let server = Server::bind(([127, 0, 0, 1], 0).into())?;
    let ep = server.address().to_string();

    let cfg = HostConfig {
        address_plan: AddressPlan {
            ipv4_prefix: [172, 25],
            ipv6_prefix: [0xfd, 0xaa, 0xbb, 0xcc, 0x00, 0x02, 0x00, 0x00],
            mac_prefix: [0x02, 0xaa],
            excluded_ipv4: Vec::new(),
        },
        port_plan: PortPlan {
            mesh_udp: 49112,
            switch_ws: 49114,
        },
        app_domain: app_domain_from_namespace("integration.example/managed/v1"),
        local_ip_provider: Arc::new(FixedIp(None)),
        ..Default::default()
    };

    let mut owner = Host::with_config([121; 32], vec![], cfg.clone())?;
    let (created_snap, first_code) = owner.create_managed_network(
        "Team".into(),
        ep.clone(),
        Access::Full,
        PURPOSE_NETWORK,
        SelectorPolicy::unrestricted(),
        |_| Ok(()),
    )?;
    assert_eq!(created_snap.owner, Some(true));
    assert!(created_snap.address.starts_with("172.25."));
    assert!(created_snap.card.starts_with("lyn1-"));

    let (mut a, stored_a) = enroll_member(&mut owner, &ep, first_code.clone(), 122, cfg.clone())?;

    // Non-owner cannot issue invites.
    assert!(
        a.issue_member_invite(
            Access::Full,
            PURPOSE_NETWORK,
            SelectorPolicy::unrestricted()
        )
        .is_err()
    );
    // Consumed code cannot be reused.
    let mut stranger = Host::with_config([127; 32], vec![], cfg.clone())?;
    assert!(
        stranger
            .join_managed_network(ep.clone(), first_code, PURPOSE_NETWORK, "Net", |_| Ok(()))
            .is_err()
    );
    assert_eq!(stranger.snapshot()?.networks.len(), 1);

    owner.start(Options::default())?;
    let (_, second_code) = owner.issue_member_invite(
        Access::Full,
        PURPOSE_NETWORK,
        SelectorPolicy::unrestricted(),
    )?;
    let (mut b, _) = enroll_member(&mut owner, &ep, second_code, 123, cfg.clone())?;
    assert!(owner.snapshot()?.running);

    a = Host::restore([122; 32], stored_a, cfg.clone())?;
    a.start(Options::default())?;
    b.start(Options::default())?;

    poll(|| {
        Ok([&owner, &a, &b]
            .iter()
            .all(|h| {
                h.snapshot()
                    .is_ok_and(|s| s.peers.len() == 2 && s.peers.iter().all(|p| p.online))
            })
            .then_some(()))
    })?;

    // Unicast A -> B through owner.
    let to_b = ip_packet(&a, &b)?;
    a.inject(Layer::Ip, &to_b)?;
    assert_eq!(poll(|| b.read())?, (Layer::Ip, to_b.clone()));
    // Source IP spoofing rejected.
    assert!(b.inject(Layer::Ip, &to_b).is_err());

    // Directed broadcast under custom 172.25.0.0/16 plan.
    let mut broadcast = ip_packet(&b, &a)?;
    broadcast[16..20].copy_from_slice(&[172, 25, 255, 255]);
    b.inject(Layer::Ip, &broadcast)?;
    assert_eq!(poll(|| a.read())?, (Layer::Ip, broadcast.clone()));
    assert_eq!(poll(|| owner.read())?, (Layer::Ip, broadcast));
    assert!(owner.snapshot()?.forwarded > 0);

    // Live revocation drops B while keeping A connected to owner.
    let b_id = b.local_id()?;
    owner.forget_peer(b_id, |_| Ok(()))?;
    assert_eq!(owner.snapshot()?.peers.len(), 1);
    poll(|| {
        Ok((a.snapshot()?.peers.len() == 1 && owner.snapshot()?.peers[0].online).then_some(()))
    })?;
    assert!(a.inject(Layer::Ip, &to_b).is_err());

    let to_owner = ip_packet(&a, &owner)?;
    a.inject(Layer::Ip, &to_owner)?;
    assert_eq!(poll(|| owner.read())?, (Layer::Ip, to_owner));

    a.stop();
    b.stop();
    owner.stop();
    let personal = a.leave_profile(|_| Ok(()))?;
    assert_eq!(personal.network, "Personal");
    Ok(())
}

#[test]
fn re_enrolling_existing_identity_updates_access_in_place_and_wrong_code_does_not_burn_invite()
-> Result<()> {
    let server = Server::bind(([127, 0, 0, 1], 0).into())?;
    let ep = server.address().to_string();
    let cfg = HostConfig {
        app_domain: app_domain_from_namespace("integration.example/reenroll/v1"),
        ..Default::default()
    };

    let mut owner = Host::with_config([214; 32], vec![], cfg.clone())?;
    let peer_identity = Identity::generate()?;
    let peer_pk = peer_identity.public_key();

    let (_, code1) = owner.create_managed_network(
        "Fleet".into(),
        ep.clone(),
        Access::Services,
        PURPOSE_NETWORK,
        SelectorPolicy::unrestricted(),
        |_| Ok(()),
    )?;

    // Wrong 8-digit code must fail without disclosing membership or burning code1.
    let wrong = format!(
        "{}{}",
        &code1[..7],
        if code1.ends_with('9') { '1' } else { '9' }
    );
    assert!(claim_invite(&ep, cfg.app_domain, wrong, PURPOSE_NETWORK, [77; 32]).is_err());
    thread::sleep(Duration::from_millis(300));

    // Real peer claims code1.
    let ep1 = ep.clone();
    let dom1 = cfg.app_domain;
    let join1 = thread::spawn(move || claim_invite(&ep1, dom1, code1, PURPOSE_NETWORK, peer_pk));
    poll(|| {
        let (_, done) = owner.poll_member_invite(|_| Ok(()))?;
        Ok(done.then_some(()))
    })?;
    join1.join().map_err(|_| Error::State)??;

    owner.set_member(
        peer_identity.id,
        "Lab Device".into(),
        Access::Services,
        |_| Ok(()),
    )?;

    // Re-enroll same persistent identity with upgraded Access::Full.
    let (_, code2) = owner.issue_member_invite(
        Access::Full,
        PURPOSE_NETWORK,
        SelectorPolicy::unrestricted(),
    )?;
    let dom2 = cfg.app_domain;
    let ep2 = ep.clone();
    let join2 = thread::spawn(move || claim_invite(&ep2, dom2, code2, PURPOSE_NETWORK, peer_pk));
    poll(|| {
        let (_, done) = owner.poll_member_invite(|_| Ok(()))?;
        Ok(done.then_some(()))
    })?;
    join2.join().map_err(|_| Error::State)??;

    let snap = owner.snapshot()?;
    assert_eq!(snap.peers.len(), 1);
    assert_eq!(snap.peers[0].id, peer_identity.id.text());
    assert_eq!(snap.peers[0].name, "Lab Device");
    assert_eq!(snap.peers[0].access, Access::Full);
    Ok(())
}

#[test]
fn multi_app_domains_cannot_cross_claim_codes_on_shared_switch() -> Result<()> {
    let server = Server::bind(([127, 0, 0, 1], 0).into())?;
    let ep = server.address().to_string();

    let cfg_a = HostConfig {
        app_domain: app_domain_from_namespace("app-alpha.example/v1"),
        ..Default::default()
    };
    let cfg_b = HostConfig {
        app_domain: app_domain_from_namespace("app-beta.example/v1"),
        ..Default::default()
    };

    let mut owner_a = Host::with_config([10; 32], vec![], cfg_a.clone())?;
    let (_, code_a) = owner_a.create_managed_network(
        "Alpha".into(),
        ep.clone(),
        Access::Full,
        PURPOSE_NETWORK,
        SelectorPolicy::unrestricted(),
        |_| Ok(()),
    )?;

    // App B attempting to claim App A's exact live 8-digit code must be rejected immediately.
    let mut joiner_b = Host::with_config([11; 32], vec![], cfg_b)?;
    assert!(
        joiner_b
            .join_managed_network(ep.clone(), code_a.clone(), PURPOSE_NETWORK, "Beta", |_| Ok(
                ()
            ))
            .is_err()
    );

    // App A's own joiner succeeds cleanly with the untouched invitation.
    let (_member_a, _) = enroll_member(&mut owner_a, &ep, code_a, 12, cfg_a)?;
    assert_eq!(owner_a.snapshot()?.peers.len(), 1);
    Ok(())
}

#[test]
fn live_channel_handle_transfers_reliable_lnc1_messages_and_custom_packet_device_works()
-> Result<()> {
    let id_a = Identity::from_secret([51; 32])?;
    let id_b = Identity::from_secret([52; 32])?;

    let probe_a = UdpSocket::bind("127.0.0.1:0")?;
    let port_a = probe_a.local_addr()?.port();
    let probe_b = UdpSocket::bind("127.0.0.1:0")?;
    let port_b = probe_b.local_addr()?.port();
    drop(probe_a);
    drop(probe_b);

    let contact_b = Contact {
        name: "B".into(),
        card: id_b.contact(),
        access: Access::Full,
        automatic: false,
        endpoint: Some(([127, 0, 0, 1], port_b).into()),
        via: None,
        meet: None,
    };
    let contact_a = Contact {
        name: "A".into(),
        card: id_a.contact(),
        access: Access::Full,
        automatic: false,
        endpoint: Some(([127, 0, 0, 1], port_a).into()),
        via: None,
        meet: None,
    };

    // Plug in an in-memory PacketDevice on host B to verify the platform-neutral device seam.
    struct MemoryDevice {
        outbound: Arc<Mutex<Vec<Vec<u8>>>>,
        inbound: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl PacketDevice for MemoryDevice {
        fn layer(&self) -> Layer {
            Layer::Ip
        }
        fn name(&self) -> &str {
            "mem0"
        }
        fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
            let mut q = self.outbound.lock().map_err(|_| Error::State)?;
            if let Some(pkt) = q.pop() {
                buf[..pkt.len()].copy_from_slice(&pkt);
                return Ok(Some(pkt.len()));
            }
            Ok(None)
        }
        fn write(&mut self, frame: &[u8]) -> Result<()> {
            self.inbound
                .lock()
                .map_err(|_| Error::State)?
                .push(frame.to_vec());
            Ok(())
        }
    }

    let b_inbound = Arc::new(Mutex::new(Vec::new()));
    let dev = Box::new(MemoryDevice {
        outbound: Arc::new(Mutex::new(Vec::new())),
        inbound: b_inbound.clone(),
    });

    let mut host_a = Host::new([51; 32], vec![contact_b])?;
    let mut host_b = Host::new([52; 32], vec![contact_a])?;
    host_a.start(Options {
        port: port_a,
        ..Default::default()
    })?;
    host_b.start_with_device(
        Options {
            port: port_b,
            ..Default::default()
        },
        dev,
    )?;
    assert_eq!(host_b.snapshot()?.interface.as_deref(), Some("mem0"));

    poll(|| {
        Ok(
            (host_a.snapshot()?.peers[0].online && host_b.snapshot()?.peers[0].online)
                .then_some(()),
        )
    })?;

    for host in [&host_a, &host_b] {
        let agreed = host.snapshot()?.peers[0]
            .negotiated
            .ok_or(Error::Unavailable)?;
        assert_eq!(
            agreed.version(leynet_host::compat::Protocol::Channel),
            Some(1)
        );
    }
    // Verify PacketDevice delivery on B.
    let pkt = ip_packet(&host_a, &host_b)?;
    host_a.inject(Layer::Ip, &pkt)?;
    poll(|| {
        let got = b_inbound.lock().map_err(|_| Error::State)?;
        Ok((got.as_slice() == [pkt.clone()]).then_some(()))
    })?;

    assert_eq!(host_a.carrier_bytes()?.direct_tx, pkt.len() as u64);
    assert_eq!(host_b.carrier_bytes()?.direct_rx, pkt.len() as u64);
    assert_eq!(host_a.carrier_bytes()?.relay_tx, 0);
    assert_eq!(host_b.carrier_bytes()?.relay_rx, 0);

    // Verify LNC1 ChannelHandle roundtrip with custom open AppScope(77).
    let scope = AppScope::from_wire_tag(77)?;
    let stale = host_a.open_channel(id_b.id, scope)?;
    assert!(matches!(
        host_a.open_channel(id_b.id, scope),
        Err(Error::State)
    ));
    host_a.revoke_app_scope(id_b.id, scope)?;
    let handle_a = host_a.open_channel(id_b.id, scope)?;
    assert!(stale.send_frame(b"stale").is_err());
    drop(stale);
    let handle_b = host_b.open_channel(id_a.id, scope)?;

    let profile = ChannelProfile {
        max_message_bytes: 64 * 1024,
        initial_credit: 16,
        max_outbound_queue: 64,
        retransmit_interval: Duration::from_millis(250),
        max_retransmits: 5,
    };
    let mut sess_a = ChannelSession::new(id_b.id, scope, handle_a.path_revision(), 1, profile)?;
    let mut sess_b = ChannelSession::new(id_a.id, scope, handle_b.path_revision(), 1, profile)?;

    handle_a.send_frame(&sess_a.open_frame()?)?;
    match handle_b
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| Error::Unavailable)?
    {
        ChannelInbound::Frame {
            path_revision,
            body,
        } => {
            if let ChannelEvent::Opened { ack_frame } =
                sess_b.receive_frame(&body, path_revision, Instant::now())?
            {
                handle_b.send_frame(&ack_frame)?;
            } else {
                return Err(Error::State);
            }
        }
        ChannelInbound::PathReset { .. } => return Err(Error::State),
    }
    match handle_a
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| Error::Unavailable)?
    {
        ChannelInbound::Frame {
            path_revision,
            body,
        } => {
            sess_a.receive_frame(&body, path_revision, Instant::now())?;
        }
        ChannelInbound::PathReset { .. } => return Err(Error::State),
    }

    let payload = vec![0x5au8; 3200]; // spans 3 LNC1 fragments
    let frames = sess_a.send_message(1, &payload, false, Instant::now())?;
    assert!(frames.len() >= 3);
    for f in frames {
        handle_a.send_frame(&f)?;
    }
    let mut delivered = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while delivered.is_none() && Instant::now() < deadline {
        if let Ok(ChannelInbound::Frame {
            path_revision,
            body,
        }) = handle_b.recv_timeout(Duration::from_millis(200))
        {
            match sess_b.receive_frame(&body, path_revision, Instant::now())? {
                ChannelEvent::Messages {
                    messages,
                    ack_frame,
                } => {
                    handle_b.send_frame(&ack_frame)?;
                    if let Some(msg) = messages.into_iter().next() {
                        delivered = Some(msg.payload);
                    }
                }
                ChannelEvent::AckOnly { ack_frame } => {
                    handle_b.send_frame(&ack_frame)?;
                }
                _ => {}
            }
        }
    }
    assert_eq!(delivered.as_deref(), Some(payload.as_slice()));
    Ok(())
}

#[cfg(feature = "psk-gateway")]
#[test]
fn in_process_psk_service_channel_and_managed_grant_work_end_to_end() -> Result<()> {
    use leynet_host::psk_rpc::{Key, Received, Responder};

    let server = Server::bind(([127, 0, 0, 1], 0).into())?;
    let ep = server.address().to_string();
    let cfg = HostConfig {
        app_domain: app_domain_from_namespace("integration.example/psk/v1"),
        local_ip_provider: Arc::new(FixedIp(None)),
        ..Default::default()
    };

    let mut owner = Host::with_config([181; 32], vec![], cfg.clone())?;
    let (_, code) = owner.create_managed_network(
        "Services".into(),
        ep.clone(),
        Access::Services,
        PURPOSE_NETWORK,
        SelectorPolicy::unrestricted(),
        |_| Ok(()),
    )?;
    let (mut member, _) = enroll_member(&mut owner, &ep, code, 182, cfg)?;

    owner.start(Options::default())?;
    member.start(Options::default())?;

    poll(|| {
        Ok((owner.snapshot()?.peers[0].online && member.snapshot()?.peers[0].online).then_some(()))
    })?;

    // Member attaches a cross-platform in-process LNS1 service exclusively for owner
    // and advertises an ephemeral 16-byte grant in its Noise heartbeats.
    let secret = [0x44u8; 16];
    let owner_id = owner.local_id()?;
    let member_id = member.local_id()?;
    let service_ep = member.attach_local_service(owner_id, Some(secret))?;

    let responder_thread = thread::spawn(move || {
        let key = Key::derive(&secret, b"leynet/test-service/v1").unwrap();
        let mut responder = Responder::new(key, 512).unwrap();
        let synthetic_peer: SocketAddr = ([127, 0, 0, 1], 1).into();
        for _ in 0..2 {
            let req = service_ep.recv_timeout(Duration::from_secs(5)).unwrap();
            match responder
                .receive(synthetic_peer, &req, Instant::now())
                .unwrap()
            {
                Received::Handshake(reply) => service_ep.send(reply).unwrap(),
                Received::Operation(op) => {
                    assert_eq!(op.body(), b"hello-service");
                    service_ep.send(op.respond(b"ok-service").unwrap()).unwrap();
                }
            }
        }
    });

    // Wait for owner to learn the ephemeral 16-byte grant from member's heartbeat.
    let grant = poll(|| match owner.peer_service_grant(member_id) {
        Ok(g) => Ok(Some(g)),
        Err(Error::ServiceUnavailable) => Ok(None),
        Err(e) => Err(e),
    })?;
    assert_eq!(*grant, secret);

    let key = Key::derive(grant.as_slice(), b"leynet/test-service/v1")?;
    let rev = owner.path_revision(member_id)?;
    let reply = owner.exchange_psk(member_id, &key, b"hello-service", rev)?;
    assert_eq!(reply, b"ok-service");

    responder_thread.join().map_err(|_| Error::State)?;
    Ok(())
}

#[derive(Default)]
struct ScopedNetwork {
    invalid: std::sync::atomic::AtomicBool,
    calls: Mutex<Vec<String>>,
}

impl leynet_host::NetworkIo for ScopedNetwork {
    fn valid(&self) -> bool {
        !self.invalid.load(std::sync::atomic::Ordering::Acquire)
    }
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        self.calls.lock().unwrap().push(format!("resolve {host}"));
        if host == "alternate.invalid" {
            return Ok(vec![
                ([127, 0, 0, 2], port).into(),
                ([127, 0, 0, 1], port).into(),
                ([127, 0, 0, 3], port).into(),
            ]);
        }
        Ok(vec![([127, 0, 0, 1], port).into()])
    }
    fn bind_udp(&self, local: std::net::SocketAddr) -> std::io::Result<UdpSocket> {
        self.calls.lock().unwrap().push("udp".into());
        UdpSocket::bind(local)
    }
    fn connect_tcp(
        &self,
        addr: std::net::SocketAddr,
        timeout: Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        self.calls.lock().unwrap().push("tcp".into());
        if addr.ip() == Ipv4Addr::new(127, 0, 0, 2) {
            return Err(std::io::ErrorKind::ConnectionRefused.into());
        }
        if addr.port() == 443 {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        std::net::TcpStream::connect_timeout(&addr, timeout)
    }
    fn local_ipv4(&self) -> Option<Ipv4Addr> {
        self.calls.lock().unwrap().push("hint".into());
        None
    }
}

#[test]
fn managed_pair_isolates_setup_verification_and_packet_carriers() -> Result<()> {
    use leynet_host::{CarrierBytes, HostPolicy};
    let server = Server::bind(([127, 0, 0, 1], 0).into())?;
    let ep = server.address().to_string();
    let network = Arc::new(ScopedNetwork::default());
    let scope = AppScope::from_wire_tag(78)?;
    let other = AppScope::from_wire_tag(79)?;
    let cfg = HostConfig {
        policy: HostPolicy::Setup { scope },
        network: Some(network.clone()),
        stun: Some("stun.invalid:3478".into()),
        ..Default::default()
    };
    let mut owner = Host::with_config([141; 32], vec![], cfg.clone())?;
    let offer = |owner: &mut Host, endpoint: String| {
        owner.create_managed_network(
            "Pair".into(),
            endpoint,
            Access::Packets,
            PURPOSE_NETWORK,
            SelectorPolicy::unrestricted(),
            |_| Ok(()),
        )
    };
    assert!(offer(&mut owner, "switch.invalid".into()).is_err());
    assert_eq!(
        network.calls.lock().unwrap().as_slice(),
        ["resolve switch.invalid", "udp", "tcp"]
    );
    network.calls.lock().unwrap().clear();
    assert!(offer(&mut owner, "alternate.invalid".into()).is_err());
    // Refusal advances to another route. A platform denial stops all attempts.
    assert_eq!(
        network.calls.lock().unwrap().as_slice(),
        ["resolve alternate.invalid", "udp", "tcp", "udp", "tcp"]
    );
    let (_, code) = offer(&mut owner, ep.clone())?;
    let (mut member, member_profiles) = enroll_member(&mut owner, &ep, code, 142, cfg.clone())?;
    let owner_profiles = owner.profiles().clone();
    let owner_key = owner.identity()?.public_key();
    let member_key = member.identity()?.public_key();
    let owner_id = owner.local_id()?;
    let member_id = member.local_id()?;
    let connect = |a: &mut Host, b: &mut Host| -> Result<()> {
        a.start(Options::default())?;
        b.start(Options::default())?;
        poll(|| Ok((a.snapshot()?.peers[0].online && b.snapshot()?.peers[0].online).then_some(())))
    };
    assert!(
        owner
            .issue_member_invite(
                Access::Packets,
                PURPOSE_NETWORK,
                SelectorPolicy::unrestricted()
            )
            .is_err()
    );
    assert!(
        owner
            .start(Options {
                relay: true,
                ..Default::default()
            })
            .is_err()
    );
    connect(&mut owner, &mut member)?;
    assert_ne!(
        owner.snapshot()?.options.unwrap().port,
        member.snapshot()?.options.unwrap().port
    );
    {
        let calls = network.calls.lock().unwrap();
        for (what, expected) in [
            ("tcp", 5),
            ("udp", 3),
            ("hint", 2),
            ("resolve stun.invalid", 2),
        ] {
            assert!(
                calls.iter().filter(|v| v.as_str() == what).count() >= expected,
                "{calls:?}"
            );
        }
    }
    for (sender, receiver) in [(&owner, &member), (&member, &owner)] {
        let id = receiver.local_id()?;
        assert!(sender.grant_app_scope(id, other).is_err());
        assert!(sender.open_channel(id, other).is_err());
        assert!(sender.open_channel_inbox(id, other).is_err());
        assert!(sender.attach_ip(|_| true).is_err());
        assert!(
            sender
                .inject(Layer::Ip, &ip_packet(sender, receiver)?)
                .is_err()
        );
        #[cfg(feature = "psk-gateway")]
        assert!(sender.attach_local_service(id, None).is_err());
    }
    let a = owner.open_channel(member_id, scope)?;
    let b = member.open_channel(owner_id, scope)?;
    a.send_frame(b"offer")?;
    assert!(
        matches!(b.recv_timeout(Duration::from_secs(3)),Ok(ChannelInbound::Frame { body,.. }) if body == b"offer")
    );
    assert_eq!(owner.carrier_bytes()?, CarrierBytes::default());
    member.revoke_app_scope(owner_id, scope)?;
    assert!(b.send_frame(b"closed").is_err());
    assert!(member.grant_app_scope(owner_id, scope).is_err());
    owner.stop();
    assert!(a.send_frame(b"stale").is_err());
    member.stop();
    let packets = |peer, direct_only| HostConfig {
        policy: HostPolicy::Packets { peer, direct_only },
        ..cfg.clone()
    };
    let mut wrong = Host::restore([141; 32], owner_profiles.clone(), packets([7; 32], false))?;
    assert!(wrong.start(Options::default()).is_err());
    let mut owner = Host::restore(
        [141; 32],
        owner_profiles.clone(),
        HostConfig {
            policy: HostPolicy::Verifying {
                peer: member_key,
                direct_only: false,
                scope,
            },
            ..cfg.clone()
        },
    )?;
    let mut member = Host::restore(
        [142; 32],
        member_profiles.clone(),
        packets(owner_key, false),
    )?;
    connect(&mut owner, &mut member)?;
    assert!(!owner.direct_ready()?);
    assert!(owner.grant_app_scope(member_id, scope).is_ok());
    assert!(owner.grant_app_scope(member_id, other).is_err());
    assert!(member.open_channel(owner_id, scope).is_err());
    let packet = ip_packet(&owner, &member)?;
    owner.inject(Layer::Ip, &packet)?;
    assert_eq!(poll(|| member.read())?, (Layer::Ip, packet.clone()));
    assert_eq!(
        owner.carrier_bytes()?,
        CarrierBytes {
            relay_tx: 1280,
            ..Default::default()
        }
    );
    assert_eq!(
        member.carrier_bytes()?,
        CarrierBytes {
            relay_rx: 1280,
            ..Default::default()
        }
    );
    owner.stop();
    member.stop();
    let mut owner = Host::restore([141; 32], owner_profiles, packets(member_key, true))?;
    let mut member = Host::restore([142; 32], member_profiles, packets(owner_key, false))?;
    connect(&mut owner, &mut member)?;
    assert!(!owner.direct_ready()?);
    assert!(owner.inject(Layer::Ip, &packet).is_err());
    let before = owner.snapshot()?.dropped;
    member.inject(Layer::Ip, &ip_packet(&member, &owner)?)?;
    poll(|| Ok((owner.snapshot()?.dropped > before).then_some(())))?;
    assert_eq!(owner.read()?, None);
    assert_eq!(owner.carrier_bytes()?, CarrierBytes::default());
    assert_eq!(member.carrier_bytes()?.relay_tx, 1280);
    network
        .invalid
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(member.inject(Layer::Ip, &packet).is_err());
    assert!(owner.direct_ready().is_err());
    Ok(())
}

#[test]
fn full_profile_round_trips_and_checks_the_resource_boundary() -> Result<()> {
    use leynet_host::mesh::{LIMIT, Mesh};
    use std::collections::BTreeSet;

    let root = Identity::from_secret([41; 32])?;
    let plan = AddressPlan::default();
    let mut ips = BTreeSet::from([root.id.ipv4(&plan)]);
    let mut peers = vec![];
    const SIZE: usize = 4096;
    for n in 1..=8192u128 {
        let id = Identity::derive_profile(&[83; 32], &n.to_be_bytes())?;
        if !ips.insert(id.id.ipv4(&plan)) {
            continue;
        }
        peers.push(Contact {
            name: format!("peer-{n}"),
            card: id.contact(),
            access: Access::Full,
            automatic: false,
            endpoint: None,
            via: None,
            meet: None,
        });
        if peers.len() == SIZE {
            break;
        }
    }
    assert_eq!(peers.len(), SIZE);
    assert!(matches!(
        Mesh::new(
            Identity::from_secret([41; 32])?,
            vec![peers[0].clone(); LIMIT + 1],
            Default::default()
        ),
        Err(Error::Capacity)
    ));
    let profiles = Profiles::personal(peers);
    let bytes = profiles.encode()?;
    let restored = Profiles::decode(&bytes)?;
    assert_eq!(restored.peers(), profiles.peers());
    let mesh = Mesh::new(root, restored.peers().to_vec(), Default::default())?;
    let now = Instant::now();
    let peers = mesh.status(now);
    assert_eq!(peers.len(), SIZE);
    for peer in peers {
        let id = leynet_host::identity::Id::parse(&peer.id)?;
        let one = mesh.peer_status(id, now).ok_or(Error::NoRoute)?;
        assert_eq!(peer.id, one.id);
        assert_eq!(peer.address, one.address);
        assert_eq!(peer.state, one.state);
    }
    Ok(())
}

fn contact(card: String) -> Contact {
    Contact {
        name: "Other".into(),
        card,
        endpoint: None,
        via: None,
        meet: None,
        automatic: false,
        access: Access::Full,
    }
}

/// Says so once nobody has it any more.
struct Tracked(Arc<AtomicU8>);
impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
impl PacketDevice for Tracked {
    fn layer(&self) -> Layer {
        Layer::Ip
    }
    fn name(&self) -> &str {
        "tracked0"
    }
    fn read(&mut self, _: &mut [u8]) -> Result<Option<usize>> {
        Ok(None)
    }
    fn write(&mut self, _: &[u8]) -> Result<()> {
        Ok(())
    }
}

#[test]
fn a_stopped_host_has_released_its_port_and_its_interface() -> Result<()> {
    let port = UdpSocket::bind("0.0.0.0:0")?.local_addr()?.port();
    let other = Identity::from_secret([92; 32])?;
    let mut host = Host::new([91; 32], vec![contact(other.contact())])?;
    let options = Options {
        port,
        ..Default::default()
    };
    let mut restart = || {
        for round in 0..100 {
            let released = Arc::new(AtomicU8::new(0));
            host.start_with_device(options, Box::new(Tracked(released.clone())))
                .unwrap_or_else(|e| panic!("start {round}: {e:?}"));
            if round % 3 == 0 {
                // Let the worker get going.
                thread::sleep(Duration::from_millis(2));
            }
            host.stop();
            assert_eq!(released.load(Ordering::SeqCst), 1, "round {round}");
        }
    };
    restart();
    // An application may do this on its only thread, or on the one of LeyNet.
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async { restart() });
    leynet_host::meeting::runtime()?.block_on(async { restart() });
    drop(UdpSocket::bind(("0.0.0.0", port))?);
    Ok(())
}

#[test]
fn a_host_has_96_channels_for_one_device_and_256_for_all() -> Result<()> {
    let peers = (1..=3)
        .map(|n| Identity::from_secret([170 + n; 32]))
        .collect::<Result<Vec<_>>>()?;
    let contacts = peers.iter().map(|peer| contact(peer.contact())).collect();
    let mut host = Host::new([170; 32], contacts)?;
    host.start(Options {
        port: 0,
        ..Default::default()
    })?;
    let open = |peer: &Identity, n: u8| {
        let scope = AppScope::try_new(n).ok_or(Error::Configuration)?;
        host.open_channel(peer.id, scope)
    };
    let mut channels = vec![];
    for (peer, most) in peers.iter().zip([96, 96, 64]) {
        for n in 1..=most {
            channels.push(open(peer, n)?);
        }
        assert!(matches!(open(peer, most + 1), Err(Error::Capacity)));
    }
    assert_eq!(channels.len(), 256);
    channels.pop();
    channels.push(open(&peers[2], 200)?);
    Ok(())
}

/// Until this is true. It takes seconds, and much longer with rooms in the way.
fn wait(what: &str, mut done: impl FnMut() -> Result<bool>) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(90);
    while !done()? {
        assert!(Instant::now() < end, "{what}");
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Whether every member has its owner and knows the four others.
fn all_connected(members: &[Host]) -> Result<bool> {
    let mut all = true;
    for member in members {
        let now = member.snapshot()?;
        all &= !now.reconnecting && now.peers.len() == 5;
    }
    Ok(all)
}

/// An owner and five members that only have the meeting point, which accepts so
/// many connections from their address. The owner leaves for a while, twice.
fn owner_returns(connections: usize, app: &str) -> Result<()> {
    let limits = Limits {
        per_source: connections,
        ..Limits::default()
    };
    let server = Server::bind_with_limits(([127, 0, 0, 1], 0).into(), limits)?;
    let ep = server.address().to_string();
    let cfg = HostConfig {
        app_domain: app_domain_from_namespace(app),
        offline_window: Duration::from_secs(3600),
        stun: Some(String::new()),
        local_ip_provider: Arc::new(FixedIp(None)),
        ..Default::default()
    };
    let mut owner = Host::with_config([180; 32], vec![], cfg.clone())?;
    let any = SelectorPolicy::unrestricted;
    let (_, mut code) = owner.create_managed_network(
        "Crowd".into(),
        ep.clone(),
        Access::Full,
        PURPOSE_NETWORK,
        any(),
        |_| Ok(()),
    )?;
    let mut members = vec![];
    for n in 1..=5 {
        let (member, _) = enroll_member(&mut owner, &ep, code.clone(), 180 + n, cfg.clone())?;
        members.push(member);
        if n < 5 {
            (_, code) = owner.issue_member_invite(Access::Full, PURPOSE_NETWORK, any())?;
        }
    }
    owner.start(Options::default())?;
    for member in &mut members {
        member.start(Options::default())?;
    }
    wait("everybody connects", || all_connected(&members))?;
    // With room for all, everybody meets everybody. Otherwise some do.
    let least = if connections > 100 { 4 } else { 1 };
    for _ in 0..2 {
        owner.stop();
        wait("the members meet", || {
            let mut met = 0;
            for member in &members {
                let now = member.snapshot()?;
                let others = now.peers.iter().filter(|p| p.via.is_some() && p.online);
                met += usize::from(now.reconnecting && others.count() >= least);
            }
            Ok(if least > 1 { met == 5 } else { met > 1 })
        })?;
        thread::sleep(Duration::from_secs(8));
        owner.start(Options::default())?;
        wait("the owner is back", || all_connected(&members))?;
    }
    Ok(())
}

#[test]
fn an_owner_returns_to_a_crowded_meeting_point() -> Result<()> {
    owner_returns(16, "integration.example/crowded/v1")
}

#[test]
fn an_owner_returns_to_a_meeting_point_with_room() -> Result<()> {
    owner_returns(128, "integration.example/spacious/v1")
}

/// The network that a device is in. Its address belongs to it.
#[derive(Clone, Default)]
struct Roaming(Arc<AtomicU8>);
impl Roaming {
    fn current(&self) -> u8 {
        self.0.load(Ordering::SeqCst)
    }

    /// The way to a meeting point from there. Whoever has left a network finds its
    /// old connections open, and nothing passes them any more.
    fn way(&self, to: SocketAddr) -> Result<SocketAddr> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let roaming = self.clone();
        thread::spawn(move || {
            for near in listener.incoming().flatten() {
                let home = roaming.current();
                let Ok(far) = TcpStream::connect(to) else {
                    continue;
                };
                let (Ok(near_too), Ok(far_too)) = (near.try_clone(), far.try_clone()) else {
                    continue;
                };
                for (mut from, mut into) in [(near, far), (far_too, near_too)] {
                    let roaming = roaming.clone();
                    thread::spawn(move || {
                        let mut buffer = [0; 4096];
                        loop {
                            let read = from.read(&mut buffer).unwrap_or(0);
                            while roaming.current() != home {
                                thread::park();
                            }
                            if read == 0 || into.write_all(&buffer[..read]).is_err() {
                                let _ = into.shutdown(Shutdown::Both);
                                return;
                            }
                        }
                    });
                }
            }
        });
        Ok(address)
    }
}
impl LocalIpProvider for Roaming {
    fn local_ipv4(&self) -> Option<Ipv4Addr> {
        Some(Ipv4Addr::new(192, 0, 2, 10 + self.current()))
    }
}

/// `leynet up` keeps running when a computer moves from one network to another.
#[test]
fn a_member_that_changes_networks_is_back_soon() -> Result<()> {
    let server = Server::bind(([127, 0, 0, 1], 0).into())?;
    let roaming = Roaming::default();
    let way = roaming.way(server.address())?.to_string();
    let cfg = |ip: Arc<dyn LocalIpProvider>| HostConfig {
        app_domain: app_domain_from_namespace("integration.example/roaming/v1"),
        stun: Some(String::new()),
        local_ip_provider: ip,
        ..Default::default()
    };
    let mut owner = Host::with_config([190; 32], vec![], cfg(Arc::new(FixedIp(None))))?;
    let (_, code) = owner.create_managed_network(
        "Roaming".into(),
        server.address().to_string(),
        Access::Full,
        PURPOSE_NETWORK,
        SelectorPolicy::unrestricted(),
        |_| Ok(()),
    )?;
    let config = cfg(Arc::new(roaming.clone()));
    let (mut member, _) = enroll_member(&mut owner, &way, code, 191, config)?;
    owner.start(Options::default())?;
    member.start(Options::default())?;
    let packet = ip_packet(&member, &owner)?;
    let arrives = || -> Result<Option<()>> {
        let _ = member.inject(Layer::Ip, &packet);
        Ok(owner.read()?.map(drop))
    };
    poll(arrives)?;

    roaming.0.fetch_add(1, Ordering::SeqCst);
    // Those on their way before may still arrive.
    thread::sleep(Duration::from_secs(1));
    while owner.read()?.is_some() {}
    // It takes about 10 s. Without a new address the devices need almost a minute.
    let start = Instant::now();
    while arrives()?.is_none() {
        assert!(start.elapsed() < Duration::from_secs(40), "still away");
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// Somebody starts a second copy of a device. The meeting point then asks the first
/// one whether it is still there.
#[test]
fn a_device_that_runs_twice_keeps_its_connection_and_its_channels() -> Result<()> {
    let switch = Switch::new(Limits::default())?;
    let traffic = switch.traffic();
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let ep = listener.local_addr()?.to_string();
    let serving = leynet_host::meeting::runtime()?.spawn(async move {
        let _ = switch.serve(listener, None, Fence::default()).await;
    });
    let cfg = HostConfig {
        app_domain: app_domain_from_namespace("integration.example/twice/v1"),
        stun: Some(String::new()),
        local_ip_provider: Arc::new(FixedIp(None)),
        ..Default::default()
    };
    let mut owner = Host::with_config([195; 32], vec![], cfg.clone())?;
    let (_, code) = owner.create_managed_network(
        "Twice".into(),
        ep.clone(),
        Access::Full,
        PURPOSE_NETWORK,
        SelectorPolicy::unrestricted(),
        |_| Ok(()),
    )?;
    let (mut member, stored) = enroll_member(&mut owner, &ep, code, 196, cfg.clone())?;
    owner.start(Options::default())?;
    member.start(Options::default())?;
    poll(|| {
        let online = |host: &Host| {
            host.snapshot()
                .is_ok_and(|s| s.peers.iter().all(|p| p.online))
        };
        Ok((online(&owner) && online(&member)).then_some(()))
    })?;
    let scope = AppScope::from_wire_tag(79)?;
    let channels = [
        owner.open_channel(member.local_id()?, scope)?,
        member.open_channel(owner.local_id()?, scope)?,
    ];

    let mut copy = Host::restore([196; 32], stored, cfg)?;
    copy.start(Options::default())?;
    poll(|| Ok((traffic.waiting.load(Ordering::Relaxed) == 1).then_some(())))?;
    // The answer must come within 3 s.
    let end = Instant::now() + Duration::from_secs(5);
    let mut n = 0u32;
    while Instant::now() < end {
        n += 1;
        for channel in &channels {
            channel.send_frame(&n.to_be_bytes())?;
        }
        for channel in &channels {
            match channel.recv_timeout(Duration::from_secs(10)) {
                Ok(ChannelInbound::Frame { body, .. }) => assert_eq!(body, n.to_be_bytes()),
                other => panic!("after {n} frames: {other:?}"),
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(copy.snapshot()?.reconnecting);
    assert_eq!(traffic.pairs.load(Ordering::Relaxed), 1);
    serving.abort();
    Ok(())
}

//! Multi-peer NAT topology and dual-path failover tests exercising real
//! `LNM1` Noise KK cryptography under port-restricted and symmetric NATs.

use leynet_core::simulation::{Link, Network};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use leynet_host::config::{AddressPlan, MeshConfig};
use leynet_host::identity::{Id, Identity};
use leynet_host::mesh::{Access, Action, Contact, Datagram, Layer, Mesh};

#[derive(Clone, Copy)]
enum Path {
    Meet,
    Via,
    Automatic,
    Unknown,
}

const LEFT: usize = 0;
const RIGHT: usize = 1;
const HELPER: usize = 2;

fn identity(seed: u8) -> Identity {
    Identity::from_secret([seed; 32]).unwrap()
}

fn contact(seed: u8, endpoint: SocketAddr) -> Contact {
    Contact {
        name: format!("peer-{seed}"),
        card: identity(seed).contact(),
        access: Access::Full,
        automatic: false,
        endpoint: Some(endpoint),
        via: None,
        meet: None,
    }
}

fn routed(seed: u8, via: u8) -> Contact {
    Contact {
        name: format!("peer-{seed}"),
        card: identity(seed).contact(),
        access: Access::Full,
        automatic: false,
        endpoint: None,
        via: Some(identity(via).id.text()),
        meet: None,
    }
}

fn introduced(seed: u8, helper: u8) -> Contact {
    Contact {
        name: format!("peer-{seed}"),
        card: identity(seed).contact(),
        access: Access::Full,
        automatic: false,
        endpoint: None,
        via: None,
        meet: Some(identity(helper).id.text()),
    }
}

fn ipv4_packet(plan: &AddressPlan, from: Id, to: Id) -> Vec<u8> {
    let mut data = vec![0u8; 64];
    data[0] = 0x45;
    data[2..4].copy_from_slice(&64u16.to_be_bytes());
    data[12..16].copy_from_slice(&plan.ipv4_of(from).octets());
    data[16..20].copy_from_slice(&plan.ipv4_of(to).octets());
    data
}

struct Topology {
    now: Instant,
    wire: Network<(SocketAddr, Vec<u8>)>,
    plan: AddressPlan,
    peers: [Mesh; 3],
    addresses: [SocketAddr; 3],
    opened: BTreeSet<(usize, usize)>,
    introductions: usize,
    direct: usize,
    delivered: Vec<(usize, Layer, Vec<u8>)>,
    symmetric: bool,
    helper_down: bool,
    expired: BTreeSet<SocketAddr>,
}

impl Topology {
    fn new(left: Path, right: Path, enabled: bool, symmetric: bool) -> Self {
        let plan = AddressPlan {
            ipv4_prefix: [172, 29],
            ipv6_prefix: [0xfd, 0x4c, 0x45, 0x59, 0x00, 0x99, 0x00, 0x00],
            mac_prefix: [0x02, 0x99],
            excluded_ipv4: Vec::new(),
        };
        let addresses = [1, 2, 3].map(|n| SocketAddr::from(([192, 0, 2, n], 50000 + u16::from(n))));
        let make_cfg = |relay: bool| MeshConfig {
            address_plan: plan.clone(),
            relay,
            ..Default::default()
        };
        let node = |me: u8, other: u8, path: Path| {
            let mut contacts = vec![contact(3, addresses[HELPER])];
            match path {
                Path::Meet => contacts.push(introduced(other, 3)),
                Path::Via => contacts.push(routed(other, 3)),
                Path::Automatic => {
                    let mut entry = routed(other, 3);
                    entry.automatic = true;
                    contacts.push(entry);
                }
                Path::Unknown => {}
            }
            Mesh::new(identity(me), contacts, make_cfg(false)).unwrap()
        };
        let helper = Mesh::new(
            identity(3),
            vec![contact(1, addresses[LEFT]), contact(2, addresses[RIGHT])],
            make_cfg(enabled),
        )
        .unwrap();
        let peers = [node(1, 2, left), node(2, 1, right), helper];
        Self {
            now: Instant::now(),
            wire: Network::new(3, 2048, 0x1e7).unwrap(),
            plan,
            peers,
            addresses,
            opened: BTreeSet::new(),
            introductions: 0,
            direct: 0,
            delivered: vec![],
            symmetric,
            helper_down: false,
            expired: BTreeSet::new(),
        }
    }

    fn send(&mut self, list: Vec<(usize, Datagram)>) {
        for (from, d) in list {
            self.schedule(from, d);
        }
        let mut steps = 0;
        while let Some(event) = self.wire.pop() {
            steps += 1;
            assert!(steps < 2048);
            let (from, to) = (event.from, event.to);
            let (destination, bytes) = event.payload;
            if self.expired.contains(&destination)
                || self.addresses[to] != destination
                || (self.helper_down && (from == HELPER || to == HELPER))
            {
                continue;
            }
            self.opened.insert((from, to));
            if to != HELPER && !self.opened.contains(&(to, from)) {
                continue;
            }
            if from != HELPER && to != HELPER {
                self.direct += 1;
                if self.symmetric {
                    continue;
                }
            }
            match self.peers[to].receive(self.addresses[from], &bytes, self.now) {
                Ok(Action::Send(packet)) => self.schedule(to, packet),
                Ok(Action::Introduce(a, b)) => {
                    self.introductions += 1;
                    assert_eq!(to, HELPER);
                    self.schedule(to, a);
                    self.schedule(to, b);
                }
                Ok(Action::Frame(layer, packet)) => self.delivered.push((to, layer, packet)),
                Ok(Action::Service { .. }) => panic!("unexpected service payload"),
                Ok(Action::Channel { .. }) => panic!("unexpected channel payload"),
                Ok(Action::None | Action::PathSample { .. }) | Err(_) => {}
            }
        }
    }

    fn schedule(&mut self, from: usize, Datagram(destination, bytes): Datagram) {
        if self.expired.contains(&destination) {
            return;
        }
        let to = self
            .addresses
            .iter()
            .position(|a| *a == destination)
            .expect("declared destination");
        assert_ne!(from, to);
        self.wire.send(from, to, (destination, bytes)).unwrap();
    }

    fn tick(&mut self, seconds: u64) {
        for _ in 0..seconds {
            let mut outgoing = Vec::new();
            for (i, node) in self.peers.iter_mut().enumerate() {
                outgoing.extend(node.tick(self.now).into_iter().map(|d| (i, d)));
            }
            self.send(outgoing);
            self.now += Duration::from_secs(1);
            self.wire.advance(Duration::from_secs(1)).unwrap();
        }
    }

    fn online(&self) -> bool {
        self.peers[LEFT]
            .status(self.now)
            .iter()
            .any(|p| p.id == identity(2).id.text() && p.online)
    }

    fn roundtrip(&mut self) {
        for (a, b) in [(LEFT, RIGHT), (RIGHT, LEFT)] {
            let frame = ipv4_packet(&self.plan, self.peers[a].id(), self.peers[b].id());
            let outbound = self.peers[a].transmit(Layer::Ip, &frame, self.now);
            self.send(outbound.into_iter().map(|d| (a, d)).collect());
            assert_eq!(self.delivered.pop(), Some((b, Layer::Ip, frame)));
            assert!(self.delivered.is_empty());
        }
    }
}

#[test]
fn introduced_peers_rekey_without_helper_behind_port_restricted_nat() {
    let mut net = Topology::new(Path::Meet, Path::Meet, true, false);
    net.tick(22);
    assert!(net.online());
    assert!(net.introductions > 0 && net.direct > 0);
    net.roundtrip();
    net.helper_down = true;
    net.tick(310);
    assert!(net.online());
    net.roundtrip();
    assert_eq!(net.peers[HELPER].forwarded, 0);
}

#[test]
fn symmetric_nat_requires_explicit_relay_without_any_implicit_service() {
    let mut direct = Topology::new(Path::Meet, Path::Meet, true, true);
    direct.tick(31);
    assert!(!direct.online());
    assert!(direct.introductions > 0 && direct.direct > 0);
    assert_eq!(direct.peers[HELPER].forwarded, 0);

    let mut relay = Topology::new(Path::Via, Path::Via, true, true);
    relay.tick(22);
    relay.roundtrip();
    assert_eq!(relay.direct, 0);
    assert_eq!(relay.introductions, 0);
    assert!(relay.peers[HELPER].forwarded > 0);
    relay.helper_down = true;
    relay.tick(35);
    assert!(!relay.online());
}

#[test]
fn explicitly_authorized_dual_path_recovers_without_repeating_frames() {
    let mut net = Topology::new(Path::Automatic, Path::Automatic, true, true);
    let relayed = |net: &Topology| {
        net.peers[LEFT]
            .status(net.now)
            .into_iter()
            .find(|peer| peer.id == identity(2).id.text())
            .unwrap()
            .relayed
    };
    net.tick(32);
    assert!(relayed(&net));
    net.roundtrip();

    net.symmetric = false;
    net.tick(22);
    assert!(!relayed(&net));
    let forwarded = net.peers[HELPER].forwarded;
    net.roundtrip();
    assert_eq!(net.peers[HELPER].forwarded, forwarded);

    net.symmetric = true;
    net.expired
        .extend([net.addresses[LEFT], net.addresses[RIGHT]]);
    net.addresses[LEFT].set_port(54111);
    net.addresses[RIGHT].set_port(54222);
    net.tick(45);
    assert!(relayed(&net));
    net.roundtrip();

    net.symmetric = false;
    net.tick(25);
    assert!(!relayed(&net));
    net.helper_down = true;
    net.tick(310);
    net.roundtrip();
}

#[test]
fn one_sided_introduction_or_disabled_helper_never_discloses_endpoints() {
    for (a, b, enabled) in [
        (Path::Automatic, Path::Unknown, true),
        (Path::Meet, Path::Unknown, true),
        (Path::Via, Path::Unknown, true),
        (Path::Meet, Path::Meet, false),
        (Path::Via, Path::Via, false),
        (Path::Via, Path::Meet, true),
    ] {
        let mut net = Topology::new(a, b, enabled, false);
        net.tick(25);
        assert_eq!(net.introductions, 0);
        assert_eq!(net.direct, 0);
        assert!(!net.online());
        assert_eq!(net.peers[HELPER].forwarded, 0);
    }
}

#[test]
fn delayed_duplicate_delivery_partition_sleep_and_rebind() {
    let mut net = Topology::new(Path::Automatic, Path::Automatic, true, false);
    net.tick(35);
    net.roundtrip();
    net.wire
        .link(
            LEFT,
            RIGHT,
            Link {
                delay: Duration::from_millis(5),
                jitter_ms: 500,
                duplicate_per_mille: 1000,
                loss_per_mille: 0,
            },
        )
        .unwrap();
    let packet = ipv4_packet(&net.plan, net.peers[LEFT].id(), net.peers[RIGHT].id());
    let data = net.peers[LEFT].transmit(Layer::Ip, &packet, net.now);
    net.send(data.into_iter().map(|p| (LEFT, p)).collect());
    assert!(net.delivered.is_empty());
    net.tick(2);
    assert_eq!(net.delivered, vec![(RIGHT, Layer::Ip, packet)]);
    assert!(net.wire.stats().duplicated > 0);
    net.delivered.clear();
    net.wire.partition(&[LEFT], &[RIGHT, HELPER]).unwrap();
    net.tick(180);
    assert!(!net.online());
    let suspend = Duration::from_secs(3600);
    net.now += suspend;
    net.wire.advance(suspend).unwrap();
    net.wire.disconnect(LEFT);
    net.expired.insert(net.addresses[LEFT]);
    net.addresses[LEFT].set_port(55001);
    net.opened.clear();
    net.wire.reset_links();
    net.tick(70);
    net.roundtrip();
    assert!(net.wire.stats().dropped > 0);
}

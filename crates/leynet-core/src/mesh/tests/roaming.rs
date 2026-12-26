//! Random days on the move: an owner and three members change networks, lose
//! them, sleep and start again while messages go back and forth in simulated
//! time. A failure names its seed. `LEYNET_TEST_DAYS` sets how many days to run
//! and `LEYNET_TEST_DAY` the first one.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::super::{Action, Datagram, Layer, Mesh, packet_destination};
use super::pinned;
use crate::Result;
use crate::channel::named::{Binding, Channel, ChannelKind, Output, Step};
use crate::channel::routed::MAX_ENCODED_PACKET;
use crate::config::MeshConfig;
use crate::identity::{Id, Identity};

const NODES: usize = 4;
const OWNER: usize = 0;
/// Simulated time goes on in steps of this many milliseconds.
const STEP: u64 = 10;
/// How long a router lets answers in, and how long everything may take to work
/// again once the network is calm.
const HOLE: u64 = 30_000;
const CALM: u64 = 45_000;
/// How long it has to work before that counts. A dead path can look alive for 30
/// seconds.
const STEADY: u64 = 40_000;

struct Random(u64);

impl Random {
    fn below(&mut self, range: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) % range
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// Where a device is connected.
#[derive(Clone, Copy, Debug)]
struct Place {
    /// The router, which everybody else sees as one public address.
    router: u8,
    host: u8,
    /// The port that the router uses for this device.
    port: u16,
    ipv6: bool,
}

impl Place {
    fn local(&self) -> SocketAddr {
        ([192, 168, self.router, self.host], 4000).into()
    }

    fn public(&self) -> SocketAddr {
        ([8, 8, 8, self.router], self.port).into()
    }

    fn global(&self) -> (Ipv6Addr, u16) {
        let router = u16::from(self.router);
        let ip = [0x2a01, 0x4f8, router, 0, 0, 0, 0, u16::from(self.host)];
        (ip.into(), 5000)
    }
}

fn hint(address: SocketAddr) -> [u8; 6] {
    let mut hint = [0; 6];
    if let SocketAddr::V4(address) = address {
        hint[..4].copy_from_slice(&address.ip().octets());
        hint[4..].copy_from_slice(&address.port().to_be_bytes());
    }
    hint
}

/// One end of a channel, with what its application has sent and seen.
#[derive(Default)]
struct Talk {
    channel: Option<Channel>,
    out: Output,
    next: u32,
    pending: VecDeque<u32>,
    arrived: BTreeSet<u32>,
    uncertain: BTreeSet<u32>,
    received: BTreeSet<u32>,
    /// How often it had to start over.
    broken: u32,
}

impl Talk {
    fn doubt(&mut self) {
        self.broken += 1;
        self.uncertain.extend(self.pending.drain(..));
    }

    fn end(&mut self) {
        if self.channel.take().is_some() {
            self.doubt();
        }
    }

    fn frames(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let Some(channel) = &mut self.channel else {
            return packets;
        };
        for (sequence, _) in std::mem::take(&mut self.out.frames) {
            let mut buffer = [0; MAX_ENCODED_PACKET];
            if let Ok(Some(length)) = channel.transmit_into(sequence, now, &mut buffer) {
                packets.push(buffer[..length].to_vec());
            }
        }
        packets
    }
}

struct Node {
    mesh: Mesh,
    place: Option<Place>,
    /// Whether its connection to the meeting point works.
    connected: bool,
    asleep: bool,
    /// Counts its moves, so that what it found out before is forgotten.
    moves: u32,
    due: u64,
    talks: Vec<Talk>,
}

/// Something that a device or the meeting point notices later.
#[derive(Clone, Copy, Debug)]
enum Later {
    Look { node: usize, moves: u32 },
    Ask { node: usize, moves: u32 },
    Connect { node: usize, moves: u32 },
    Closed { node: usize, peer: usize },
    Arrive { node: usize, moves: u32 },
    Wake { node: usize },
}

/// Where a packet comes from, unless that is the meeting point, where it goes
/// and what is in it.
type Flight = (Option<SocketAddr>, usize, Vec<u8>);

struct World {
    random: Random,
    start: Instant,
    ms: u64,
    nodes: Vec<Node>,
    ids: Vec<Id>,
    binding: Binding,
    later: Vec<(u64, Later)>,
    /// Packets by the time when they arrive, and then in the order of sending.
    flying: BTreeMap<(u64, u64), Flight>,
    sent: u64,
    /// Connections over the meeting point, and when they were made.
    legs: BTreeMap<(usize, usize), u64>,
    /// Routers that let no UDP through.
    closed: BTreeSet<u8>,
    /// When a device last sent something to an address.
    holes: BTreeMap<(usize, SocketAddr), u64>,
    delay: u64,
    loss: u64,
    /// Every packet that an application has sent or seen.
    packets: u64,
    seen: BTreeSet<(usize, u64)>,
    history: Vec<String>,
}

fn key(node: usize) -> Result<Identity> {
    Identity::from_secret([31 + node as u8; 32])
}

fn mesh(node: usize) -> Result<Mesh> {
    let marker = MeshConfig::default().port_plan.switch_marker();
    let config = MeshConfig {
        offline_window: Duration::from_secs(3600),
        ..Default::default()
    };
    if node == OWNER {
        let members = (1..NODES).map(|n| Ok(pinned(&key(n)?, marker)));
        let mut mesh = Mesh::new(key(node)?, members.collect::<Result<_>>()?, config)?;
        mesh.set_managed_owner()?;
        return Ok(mesh);
    }
    let owner = key(OWNER)?;
    let mut mesh = Mesh::new(key(node)?, vec![pinned(&owner, marker)], config)?;
    mesh.set_managed_member(owner.id)?;
    Ok(mesh)
}

impl World {
    fn new(seed: u64) -> Result<Self> {
        let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let (delay, loss) = (2 + random.below(120), random.below(6));
        let node = |n| {
            Ok(Node {
                mesh: mesh(n)?,
                place: None,
                connected: false,
                asleep: false,
                moves: 0,
                due: 0,
                talks: (0..NODES).map(|_| Talk::default()).collect(),
            })
        };
        let mut world = Self {
            random,
            start: Instant::now(),
            ms: 0,
            nodes: (0..NODES).map(node).collect::<Result<_>>()?,
            ids: (0..NODES).map(|n| Ok(key(n)?.id)).collect::<Result<_>>()?,
            binding: Binding::new(ChannelKind::Messages, "roaming", None)?,
            later: Vec::new(),
            flying: BTreeMap::new(),
            sent: 0,
            legs: BTreeMap::new(),
            closed: BTreeSet::new(),
            holes: BTreeMap::new(),
            delay,
            loss,
            packets: 0,
            seen: BTreeSet::new(),
            history: vec![format!("{delay} ms away, {loss} % lost")],
        };
        for node in 0..NODES {
            world.arrive(node);
        }
        Ok(world)
    }

    fn now(&self) -> Instant {
        self.start + Duration::from_millis(self.ms)
    }

    fn note(&mut self, text: String) {
        self.history.push(format!("{} ms: {text}", self.ms));
    }

    fn after(&mut self, least: u64, most: u64, later: Later) {
        let at = self.ms + least + self.random.below(most - least);
        self.later.push((at, later));
    }

    /// A device loses its network. Others notice at once, or much later.
    fn depart(&mut self, node: usize) {
        self.nodes[node].place = None;
        self.nodes[node].connected = false;
        self.nodes[node].moves += 1;
        let legs: Vec<_> = self.legs.keys().copied().collect();
        for (a, b) in legs
            .into_iter()
            .filter(|leg| leg.0 == node || leg.1 == node)
        {
            self.legs.remove(&(a, b));
            let most = if self.random.chance(50) { 500 } else { 20_000 };
            let peer = a + b - node;
            self.after(
                1,
                most,
                Later::Closed {
                    node: peer,
                    peer: node,
                },
            );
            self.after(1, 3_000, Later::Closed { node, peer });
        }
    }

    /// A device gets a network, perhaps with an address that another one had.
    fn arrive(&mut self, node: usize) {
        let router = 1 + self.random.below(4) as u8;
        let mut host = 10 + self.random.below(6) as u8;
        let mut port = 20_000 + self.random.below(6) as u16;
        let taken: Vec<_> = self.nodes.iter().filter_map(|n| n.place).collect();
        let near = || taken.iter().filter(|place| place.router == router);
        while near().any(|place| place.host == host) {
            host += 1;
        }
        while near().any(|place| place.port == port) {
            port += 1;
        }
        let place = Place {
            router,
            host,
            port,
            ipv6: self.random.chance(40),
        };
        self.note(format!("device {node} is at {place:?}"));
        self.nodes[node].place = Some(place);
        self.nodes[node].moves += 1;
        let moves = self.nodes[node].moves;
        self.after(1, 3_000, Later::Look { node, moves });
        self.after(100, 3_000, Later::Connect { node, moves });
    }

    fn event(&mut self) -> Result<()> {
        let node = self.random.below(NODES as u64) as usize;
        match self.random.below(100) {
            0..35 => {
                self.depart(node);
                self.arrive(node);
            }
            35..50 => {
                let gone = 1 + self.random.below(60_000);
                self.note(format!("device {node} has no network for {gone} ms"));
                self.depart(node);
                let moves = self.nodes[node].moves;
                self.after(gone, gone + 1, Later::Arrive { node, moves });
            }
            50..65 => {
                let port = 20_000 + self.random.below(200) as u16;
                let taken = |n: &Node| n.place.is_some_and(|place| place.port == port);
                if !self.nodes.iter().any(taken)
                    && let Some(place) = &mut self.nodes[node].place
                {
                    place.port = port;
                    let moves = self.nodes[node].moves;
                    self.note(format!("the router of device {node} uses port {port}"));
                    self.after(1, 18_000, Later::Ask { node, moves });
                }
            }
            65..80 => {
                let router = 1 + self.random.below(4) as u8;
                if !self.closed.remove(&router) {
                    self.closed.insert(router);
                }
                self.note(format!("routers without UDP: {:?}", self.closed));
            }
            80..90 => {
                if !self.nodes[node].asleep {
                    let long = 1 + self.random.below(90_000);
                    self.note(format!("device {node} sleeps for {long} ms"));
                    self.nodes[node].asleep = true;
                    self.after(long, long + 1, Later::Wake { node });
                }
            }
            _ => self.restart(node)?,
        }
        Ok(())
    }

    /// The program ends without a word and starts again in the same place.
    fn restart(&mut self, node: usize) -> Result<()> {
        self.note(format!("device {node} starts again"));
        let now = self.now();
        let saved = self.nodes[node].mesh.directory_snapshot(now);
        self.nodes[node].mesh = mesh(node)?;
        if let Some(saved) = saved {
            self.nodes[node]
                .mesh
                .restore_directory(&saved, Duration::from_secs(1), now)?;
        }
        for talk in &mut self.nodes[node].talks {
            talk.end();
        }
        let place = self.nodes[node].place;
        self.depart(node);
        // It knows nothing of the connections that it had.
        self.later
            .retain(|(_, later)| !matches!(later, Later::Closed { node: n, .. } if *n == node));
        let moves = self.nodes[node].moves;
        if place.is_some() {
            self.nodes[node].place = place;
            self.after(1, 500, Later::Look { node, moves });
            self.after(100, 1_500, Later::Connect { node, moves });
        } else {
            self.after(1, 30_000, Later::Arrive { node, moves });
        }
        Ok(())
    }

    fn notice(&mut self, later: Later) {
        let now = self.now();
        let node = match later {
            Later::Look { node, .. }
            | Later::Ask { node, .. }
            | Later::Connect { node, .. }
            | Later::Closed { node, .. }
            | Later::Arrive { node, .. }
            | Later::Wake { node } => node,
        };
        if self.nodes[node].asleep && !matches!(later, Later::Wake { .. }) {
            self.after(100, 1_000, later);
            return;
        }
        let device = &mut self.nodes[node];
        match later {
            Later::Look { moves, .. } | Later::Ask { moves, .. } => {
                let Some(place) = device.place.filter(|_| device.moves == moves) else {
                    return;
                };
                let mut hints = [0; 12];
                hints[..6].copy_from_slice(&hint(place.local()));
                let asked = matches!(later, Later::Ask { .. });
                if asked && !self.closed.contains(&place.router) {
                    hints[6..].copy_from_slice(&hint(place.public()));
                }
                device.mesh.set_udp_hints(hints);
                let global = place.ipv6.then(|| place.global());
                device.mesh.set_udp_ipv6_hint(global);
                device.due = self.ms;
                // It asks again and again, because routers change their minds.
                let (least, most) = if asked { (6_000, 18_000) } else { (50, 1_000) };
                self.after(least, most, Later::Ask { node, moves });
            }
            Later::Connect { moves, .. } if device.moves == moves => device.connected = true,
            Later::Arrive { moves, .. } if device.moves == moves => self.arrive(node),
            Later::Closed { peer, .. } => {
                // Unless they are connected again already.
                device.mesh.reset_meeting_leg(self.ids[peer], now);
                device.due = self.ms;
            }
            Later::Wake { .. } => device.asleep = false,
            _ => {}
        }
    }

    /// The meeting point connects who asks for it.
    fn connect(&mut self) {
        let now = self.now();
        let wants = |a: usize, b: usize| {
            let node = &self.nodes[a];
            node.connected
                && !node.asleep
                && (a == OWNER || b == OWNER || node.mesh.meeting_peers(now).contains(&self.ids[b]))
        };
        let mut found = Vec::new();
        for a in 0..NODES {
            for b in a + 1..NODES {
                if self.legs.contains_key(&(a, b)) {
                    // A room is over once nobody needs it.
                    if a != OWNER && !wants(a, b) && !wants(b, a) {
                        found.push((a, b, false));
                    }
                } else if wants(a, b) && wants(b, a) {
                    found.push((a, b, true));
                }
            }
        }
        for (a, b, open) in found {
            if open {
                self.legs.insert((a, b), self.ms);
                // A new connection replaces the last one at both ends.
                for (node, peer) in [(a, b), (b, a)] {
                    let old = |later: &Later| {
                        matches!(later, Later::Closed { node: n, peer: p }
                        if (*n, *p) == (node, peer))
                    };
                    let before = self.later.len();
                    self.later.retain(|(_, later)| !old(later));
                    if self.later.len() < before {
                        self.notice(Later::Closed { node, peer });
                    }
                }
            } else {
                self.legs.remove(&(a, b));
            }
        }
    }

    fn send(&mut self, from: usize, Datagram(to, bytes): Datagram) -> Result<()> {
        let marker = self.nodes[from].mesh.config().port_plan.switch_marker();
        let Some(place) = self.nodes[from].place else {
            return Ok(());
        };
        let target = packet_destination(&bytes)?;
        let open = |place: &Place| !self.closed.contains(&place.router);
        let (source, node) = if to == marker {
            let node = self.ids.iter().position(|id| *id == target).unwrap();
            if !self.legs.contains_key(&(from.min(node), from.max(node))) {
                return Ok(());
            }
            (None, node)
        } else {
            let source = if to.is_ipv6() {
                place.global().into()
            } else if to == place.public() || to.ip().to_string().starts_with("192.") {
                place.local()
            } else {
                place.public()
            };
            self.holes.insert((from, to), self.ms);
            let node = self.nodes.iter().position(|node| {
                node.place.is_some_and(|there| {
                    let near = there.router == place.router;
                    near && to == there.local()
                        || !near && open(&place) && open(&there) && to == there.public()
                        || open(&place)
                            && open(&there)
                            && place.ipv6
                            && there.ipv6
                            && to == there.global().into()
                })
            });
            let Some(node) = node else { return Ok(()) };
            (Some(source), node)
        };
        if source.is_some() && self.random.chance(self.loss) {
            return Ok(());
        }
        let twice = source.is_some() && self.random.chance(2);
        for _ in 0..1 + u64::from(twice) {
            // The meeting point keeps everything in order.
            let jitter = if source.is_some() {
                self.random.below(30)
            } else {
                0
            };
            self.sent += 1;
            let at = (self.ms + self.delay + jitter, self.sent);
            self.flying.insert(at, (source, node, bytes.clone()));
        }
        Ok(())
    }

    fn deliver(&mut self, source: Option<SocketAddr>, node: usize, bytes: &[u8]) -> Result<()> {
        let marker = self.nodes[node].mesh.config().port_plan.switch_marker();
        let Some(place) = self.nodes[node].place else {
            return Ok(());
        };
        // A router lets only answers in.
        if let Some(source) = source
            && source != marker
            && source.ip().is_ipv4()
            && !source.ip().to_string().starts_with("192.")
        {
            let opened = self.holes.get(&(node, source));
            if self.closed.contains(&place.router) || opened.is_none_or(|at| self.ms - at > HOLE) {
                return Ok(());
            }
        }
        if self.nodes[node].asleep {
            return Ok(());
        }
        let now = self.now();
        let from = source.unwrap_or(marker);
        match self.nodes[node].mesh.receive(from, bytes, now) {
            Ok(Action::Send(reply)) => self.send(node, reply)?,
            Ok(Action::Introduce(a, b)) => {
                self.send(node, a)?;
                self.send(node, b)?;
            }
            Ok(Action::Frame(Layer::Ethernet, frame)) => {
                let number = u64::from_be_bytes(frame[14..22].try_into().unwrap());
                let (to, sender) = (usize::from(frame[22]), usize::from(frame[23]));
                let plan = &self.nodes[node].mesh.config().address_plan;
                assert_eq!(to, node, "{:#?}", self.history);
                assert_eq!(frame[6..12], plan.mac_of(self.ids[sender]));
                assert!(
                    self.seen.insert((node, number)),
                    "packet {number} came twice: {:#?}",
                    self.history
                );
            }
            Ok(Action::Channel {
                from,
                path_revision,
                body,
                ..
            }) => {
                let peer = self.ids.iter().position(|id| *id == from).unwrap();
                self.hear(node, peer, path_revision, &body)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn hear(&mut self, node: usize, peer: usize, revision: u64, body: &[u8]) -> Result<()> {
        let now = self.now();
        let talk = &mut self.nodes[node].talks[peer];
        let Some(channel) = &mut talk.channel else {
            return Ok(());
        };
        let mut replies = Vec::new();
        match channel.receive(body, revision, now, || Ok(0), usize::MAX, &mut talk.out) {
            Ok(Step::Reply(reply) | Step::Paired(reply)) => replies.push(reply),
            Ok(Step::Restarted { reply, uncertain }) => {
                assert_eq!(uncertain, talk.pending.len(), "{:#?}", self.history);
                talk.doubt();
                replies.push(reply);
            }
            Ok(Step::Frame {
                acknowledge,
                delivered,
                ..
            }) => {
                talk.arrived.extend(talk.pending.drain(..delivered));
                if acknowledge {
                    let mut buffer = [0; MAX_ENCODED_PACKET];
                    let length = channel.acknowledge_into(&mut buffer)?;
                    replies.push(buffer[..length].to_vec());
                }
                for message in std::mem::take(&mut talk.out.messages) {
                    let number = u32::from_be_bytes(message.payload[..4].try_into().unwrap());
                    assert_eq!(usize::from(message.payload[4]), peer);
                    assert!(
                        talk.received.last().is_none_or(|last| *last < number),
                        "message {number} from {peer} came again or too late: {:#?}",
                        self.history
                    );
                    talk.received.insert(number);
                }
                replies.extend(talk.frames(now));
            }
            Ok(Step::Update(_) | Step::Full | Step::Dropped) => panic!("nobody sent an update"),
            Ok(Step::Ignored | Step::Unknown) => {}
            Ok(Step::Closed(_)) | Err(_) => talk.end(),
        }
        self.speak(node, peer, replies)
    }

    fn speak(&mut self, node: usize, peer: usize, packets: Vec<Vec<u8>>) -> Result<()> {
        let (now, scope) = (self.now(), self.binding.scope());
        for packet in packets {
            let mesh = &mut self.nodes[node].mesh;
            // What cannot go out now is sent again.
            if let Ok((datagram, _)) = mesh.send_channel_frame(self.ids[peer], scope, &packet, now)
            {
                self.send(node, datagram)?;
            }
        }
        Ok(())
    }

    /// What the application on a device does ten times in a second.
    fn work(&mut self, node: usize, peer: usize) -> Result<()> {
        let (now, scope) = (self.now(), self.binding.scope());
        let id = self.ids[peer];
        let Node { mesh, talks, .. } = &mut self.nodes[node];
        let talk = &mut talks[peer];
        let revision = mesh.online_revision(id, now);
        let old = talk.channel.as_ref().map(Channel::revision);
        // A changed revision ends a channel. A quiet path does not.
        if old.is_some() && old != mesh.peer_path_revision(id) {
            talk.end();
        }
        if talk.channel.is_none()
            && let Some(revision) = revision
        {
            mesh.grant_app_scope(id, scope)?;
            let own = mesh.id();
            let binding = self.binding.clone();
            talk.channel = Some(Channel::new(own, id, revision, binding, 64, false)?);
        }
        let Some(channel) = &mut talk.channel else {
            return Ok(());
        };
        let mut packets = Vec::from_iter(channel.probe(now));
        match channel.tick(now, &mut talk.out) {
            Ok(open) => packets.extend(open),
            Err(_) => talk.end(),
        }
        packets.extend(talk.frames(now));
        if let Some(channel) = talk.channel.as_mut().filter(|channel| channel.ready())
            && talk.pending.len() < 8
            && self.random.chance(20)
        {
            let mut payload = talk.next.to_be_bytes().to_vec();
            payload.push(node as u8);
            payload.resize(5 + self.random.below(3_000) as usize, 7);
            channel.send(1, &payload, now, &mut talk.out)?;
            talk.pending.push_back(talk.next);
            talk.next += 1;
            packets.extend(talk.frames(now));
        }
        self.speak(node, peer, packets)?;
        if self.random.chance(10) {
            self.packets += 1;
            let plan = &self.nodes[node].mesh.config().address_plan;
            let mut frame = plan.mac_of(id).to_vec();
            frame.extend(plan.mac_of(self.ids[node]));
            frame.extend([0x88, 0xb5]);
            frame.extend(self.packets.to_be_bytes());
            frame.extend([peer as u8, node as u8]);
            let mesh = &mut self.nodes[node].mesh;
            for datagram in mesh.transmit(Layer::Ethernet, &frame, now) {
                self.send(node, datagram)?;
            }
        }
        Ok(())
    }

    fn run(&mut self, ms: u64) -> Result<()> {
        let end = self.ms + ms;
        while self.ms < end {
            self.ms += STEP;
            let due = |(at, _): &mut (u64, Later)| *at <= self.ms;
            let mut noticed: Vec<_> = self.later.extract_if(.., due).collect();
            noticed.sort_by_key(|(at, _)| *at);
            for (_, later) in noticed {
                self.notice(later);
            }
            while let Some(first) = self.flying.first_entry().filter(|e| e.key().0 <= self.ms) {
                let (source, node, bytes) = first.remove();
                self.deliver(source, node, &bytes)?;
            }
            if self.ms.is_multiple_of(100) {
                self.connect();
            }
            for node in 0..NODES {
                if self.nodes[node].asleep {
                    continue;
                }
                if self.ms >= self.nodes[node].due {
                    self.nodes[node].due = self.ms + 200 + self.random.below(20);
                    let now = self.now();
                    for datagram in self.nodes[node].mesh.tick(now) {
                        self.send(node, datagram)?;
                    }
                }
                if self.ms.is_multiple_of(100) {
                    for peer in (0..NODES).filter(|peer| *peer != node) {
                        self.work(node, peer)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn pairs() -> impl Iterator<Item = (usize, usize)> {
        (0..NODES).flat_map(|a| (0..NODES).filter_map(move |b| (a != b).then_some((a, b))))
    }

    /// Whether UDP can get from one device to the other.
    fn direct(&self, a: usize, b: usize) -> bool {
        let [Some(a), Some(b)] = [a, b].map(|n| self.nodes[n].place) else {
            return false;
        };
        let open = [a, b].iter().all(|p| !self.closed.contains(&p.router));
        a.router == b.router || open
    }

    /// What does not work although nothing is in the way. Without the owner, only
    /// the members can reach each other.
    fn trouble(&self) -> Vec<String> {
        let now = self.now();
        let mut trouble = Vec::new();
        let away = self.nodes[OWNER].place.is_none();
        for (a, b) in Self::pairs().filter(|(a, b)| !away || a.min(b) != &OWNER) {
            let node = &self.nodes[a];
            let status = node.mesh.peer_status(self.ids[b], now);
            if !status.as_ref().is_some_and(|status| status.online) {
                trouble.push(format!("{a} does not reach {b}"));
            } else if self.direct(a, b) != node.mesh.uses_shortcut(self.ids[b], now) {
                let endpoint = status.and_then(|status| status.endpoint);
                trouble.push(format!("{a} takes the wrong way to {b}: {endpoint:?}"));
            }
            if !node.talks[b].channel.as_ref().is_some_and(Channel::ready) {
                trouble.push(format!("{a} has no channel with {b}"));
            }
        }
        trouble
    }

    /// Bring everybody back and leave the network alone.
    fn calm(&mut self) -> Result<u64> {
        self.note("calm".into());
        for node in 0..NODES {
            self.nodes[node].asleep = false;
            if self.nodes[node].place.is_none() {
                self.arrive(node);
            }
        }
        self.settle()
    }

    /// The time until everything works that can.
    fn settle(&mut self) -> Result<u64> {
        // Old paths can look alive for a moment, so it has to work for a while.
        self.loss = 0;
        let (start, mut good) = (self.ms, self.ms);
        while self.ms - good < STEADY {
            self.run(200)?;
            let trouble = self.trouble();
            if !trouble.is_empty() {
                good = self.ms;
            }
            assert!(good - start < CALM, "{trouble:#?}\n{:#?}", self.history);
        }
        Ok(good - start)
    }

    fn broken(&self) -> u32 {
        let talks = self.nodes.iter().flat_map(|node| &node.talks);
        talks.map(|talk| talk.broken).sum()
    }

    /// Every message came, or its sender knows that it may not have come.
    fn check(&self) {
        for (a, b) in Self::pairs() {
            let (sender, receiver) = (&self.nodes[a].talks[b], &self.nodes[b].talks[a]);
            for number in 0..sender.next {
                let came = receiver.received.contains(&number);
                let known = sender.pending.contains(&number) || sender.uncertain.contains(&number);
                assert!(
                    came || known && !sender.arrived.contains(&number),
                    "message {number} from {a} to {b} is lost: {:#?}",
                    self.history
                );
            }
        }
    }
}

fn a_day_on_the_move(seed: u64) -> Result<()> {
    let mut world = World::new(seed)?;
    let mut slowest = 0;
    let loss = world.loss;
    for _ in 0..3 {
        world.loss = loss;
        for _ in 0..6 {
            world.event()?;
            let pause = [50, 1_000, 10_000, 40_000][world.random.below(4) as usize];
            let pause = 10 + world.random.below(pause);
            world.run(pause)?;
            world.check();
        }
        slowest = slowest.max(world.calm()?);
        // Then everything stays as it is.
        let broken = world.broken();
        world.run(20_000)?;
        assert_eq!(world.broken(), broken, "{:#?}", world.history);
        assert_eq!(world.trouble(), [""; 0], "{:#?}", world.history);
        world.check();
        if world.random.chance(50) {
            world.note("the owner goes away".into());
            world.depart(OWNER);
            slowest = slowest.max(world.settle()?);
            world.check();
        }
    }
    println!(
        "{slowest} ms, {} broken, {} packets",
        world.broken(),
        world.seen.len()
    );
    Ok(())
}

#[test]
fn messages_survive_days_on_the_move() -> Result<()> {
    let number = |name| std::env::var(name).ok().and_then(|text| text.parse().ok());
    let first = number("LEYNET_TEST_DAY").unwrap_or(1);
    for seed in first..first + number("LEYNET_TEST_DAYS").unwrap_or(12) {
        println!("seed {seed}");
        a_day_on_the_move(seed)?;
    }
    Ok(())
}

//! A managed network with one hostile member. It has valid keys, so it can
//! seal any content. It must never crash another device, change anyone else's
//! roster or cut the owner off from an honest member.
#![no_main]
use leynet_core::{
    config::MeshConfig,
    identity::{Id, Identity},
    mesh::{Access, Action, Contact, Datagram, Mesh, packet_destination},
};
use libfuzzer_sys::{arbitrary, arbitrary::Arbitrary, fuzz_target};
use std::{
    cell::RefCell,
    collections::VecDeque,
    net::SocketAddr,
    time::{Duration, Instant},
};

#[derive(Arbitrary, Clone, Debug)]
enum Step {
    /// Sealed by the hostile member, for the owner or the other member.
    Sealed { owner: bool, kind: u8, body: Vec<u8> },
    /// Unauthenticated bytes from the internet or the meeting point.
    Raw { to: u8, direct: bool, bytes: Vec<u8> },
    /// A genuine packet, damaged in one place.
    Damaged { at: u16, with: u8 },
    Wait(u8),
}

struct World {
    nodes: [Mesh; 3],
    ids: [Id; 3],
    marker: SocketAddr,
    wire: VecDeque<(usize, Datagram)>,
    last: Vec<u8>,
    now: Instant,
}
const OWNER: usize = 0;
const HOSTILE: usize = 1;
const HONEST: usize = 2;

impl World {
    fn new() -> Self {
        let marker = MeshConfig::default().port_plan.switch_marker();
        let keys = [201, 202, 203].map(|n| Identity::from_secret([n; 32]).expect("valid key"));
        let contacts = [&keys[0], &keys[1], &keys[2]].map(|key| Contact {
            name: "Peer".into(),
            card: key.contact(),
            access: Access::Full,
            automatic: false,
            endpoint: Some(marker),
            via: None,
            meet: None,
        });
        let [owner, a, b] = keys;
        let ids = [owner.id, a.id, b.id];
        let [card, roster @ ..] = contacts;
        let mut owner = Mesh::new(owner, roster.into(), MeshConfig::default()).expect("owner");
        owner.set_managed_owner().expect("owner");
        let member = |key| {
            let mut mesh = Mesh::new(key, vec![card.clone()], MeshConfig::default()).expect("member");
            mesh.set_managed_member(ids[OWNER]).expect("member");
            mesh
        };
        let mut world = Self {
            nodes: [owner, member(a), member(b)],
            ids,
            marker,
            wire: VecDeque::new(),
            last: Vec::new(),
            now: Instant::now(),
        };
        world.wait(1200);
        for node in [HOSTILE, HONEST] {
            assert_eq!(world.nodes[node].status(world.now).len(), 2, "setup");
        }
        world
    }
    fn deliver(&mut self) {
        // A reply to a reply must not go on forever.
        for _ in 0..256 {
            let Some((from, Datagram(to, bytes))) = self.wire.pop_front() else {
                return;
            };
            let Some(target) = packet_destination(&bytes)
                .ok()
                .and_then(|id| self.ids.iter().position(|i| *i == id))
            else {
                continue;
            };
            let source = if to == self.marker {
                // Members only share a leg with the owner here.
                if from != OWNER && target != OWNER {
                    continue;
                }
                self.marker
            } else {
                ([8, 8, 8, from as u8 + 1], 4001).into()
            };
            let action = self.nodes[target].receive(source, &bytes, self.now);
            self.last = bytes;
            match action {
                Ok(Action::Send(reply)) => self.wire.push_back((target, reply)),
                Ok(Action::Introduce(x, y)) => self.wire.extend([(target, x), (target, y)]),
                _ => {}
            }
        }
        self.wire.clear();
    }
    fn wait(&mut self, ms: u64) {
        for _ in 0..ms.div_ceil(200) {
            self.now += Duration::from_millis(200);
            for n in 0..3 {
                let packets = self.nodes[n].tick(self.now);
                self.wire.extend(packets.into_iter().map(|p| (n, p)));
            }
            self.deliver();
        }
    }
    fn honest_pair_works(&mut self) {
        for (from, to) in [(OWNER, HONEST), (HONEST, OWNER)] {
            let sealed = self.nodes[from].seal_service_request(self.ids[to], b"ping", self.now);
            let Datagram(_, bytes) = sealed.expect("the honest pair stays connected");
            match self.nodes[to].receive(self.marker, &bytes, self.now) {
                Ok(Action::Service { from: peer, body, .. }) => {
                    assert!(peer == self.ids[from] && body == b"ping");
                }
                other => panic!("the honest pair lost a packet: {other:?}"),
            }
        }
    }
}

// Setting up takes far longer than a step, so runs share a network for a
// while. A failure prints every step that network has seen.
const SHARED: usize = 200;
thread_local! {
    static WORLD: RefCell<(Option<World>, usize)> = const { RefCell::new((None, 0)) };
    static HISTORY: RefCell<Vec<Step>> = const { RefCell::new(Vec::new()) };
}

fuzz_target!(
    init: {
        let report = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            HISTORY.with_borrow(|steps| eprintln!("Steps since setup: {steps:?}"));
            report(info);
        }));
    },
    |steps: Vec<Step>| {
        WORLD.with_borrow_mut(|(world, runs)| {
            if *runs % SHARED == 0 {
                *world = None;
                HISTORY.with_borrow_mut(Vec::clear);
            }
            *runs += 1;
            HISTORY.with_borrow_mut(|h| h.extend(steps.iter().take(48).cloned()));
            attack(world.get_or_insert_with(World::new), steps);
        });
    }
);

fn attack(world: &mut World, steps: Vec<Step>) {
    for step in steps.into_iter().take(48) {
        match step {
            Step::Sealed { owner, kind, mut body } => {
                body.truncate(1300);
                body.insert(0, kind);
                let to = world.ids[if owner { OWNER } else { HONEST }];
                if let Ok(packet) = world.nodes[HOSTILE].seal_unchecked(to, &body, world.now) {
                    world.wire.push_back((HOSTILE, packet));
                }
            }
            Step::Raw { to, direct, bytes } => {
                let source = if direct { ([9, 9, 9, 9], 9).into() } else { world.marker };
                let _ = world.nodes[usize::from(to) % 3].receive(source, &bytes, world.now);
            }
            Step::Damaged { at, with } => {
                let mut bytes = world.last.clone();
                if let Some(target) = packet_destination(&bytes)
                    .ok()
                    .and_then(|id| world.ids.iter().position(|i| *i == id))
                {
                    let at = usize::from(at) % bytes.len();
                    bytes[at] ^= with;
                    let _ = world.nodes[target].receive(world.marker, &bytes, world.now);
                }
            }
            Step::Wait(ms) => world.wait(ms.into()),
        }
        world.deliver();
    }
    assert_eq!(world.nodes[OWNER].status(world.now).len(), 2);
    let mut peers = world.nodes[HONEST].status(world.now);
    peers.retain(|p| p.id != world.ids[OWNER].text() && p.id != world.ids[HOSTILE].text());
    assert!(peers.is_empty(), "the hostile member added {peers:?}");
    world.honest_pair_works();
}

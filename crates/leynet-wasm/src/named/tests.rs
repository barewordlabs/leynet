use std::time::Duration;

use leynet_core::channel::named::{self, MAX_MESSAGE};
use leynet_core::config::{AddressPlan, MeshConfig, PortPlan, app_domain_from_namespace};
use leynet_core::identity::Identity;
use leynet_core::mesh::{Access, Action, Contact, Datagram, Mesh};

use super::*;
use crate::mesh::{ChannelProfileConfig, MAX_WASM_CHANNELS, WasmContactInput};

const START: u64 = 1_766_000_000_000;
const MESSAGES: u8 = ChannelKind::Messages as u8;
const RPC: u8 = ChannelKind::Rpc as u8;

fn client(me: &Identity, peer: &Identity) -> WasmMesh {
    let contact = WasmContactInput {
        name: "Peer".into(),
        card: peer.contact(),
        access: Access::Full,
    };
    let domain = app_domain_from_namespace("example.org/named/v1");
    let profile = ChannelProfileConfig::default();
    let secret = *me.storage_key();
    WasmMesh::new(
        secret,
        domain,
        vec![contact],
        AddressPlan::default(),
        profile,
    )
    .unwrap()
}

fn config(peer: Id, kind: u8, name: &str) -> NamedChannelConfig {
    NamedChannelConfig {
        peer_id: peer.text(),
        kind,
        name: name.into(),
        stream: (kind == ChannelKind::Stream as u8).then_some(3),
        passive: false,
        ttl_ms: 0,
    }
}

fn scope_of(kind: ChannelKind, name: &str) -> AppScope {
    Binding::new(kind, name, None).unwrap().scope()
}

/// Two clients on a link that can lose or delay packets, in simulated time.
struct Pair {
    peers: [WasmMesh; 2],
    events: [Vec<MeshEvent>; 2],
    now: u64,
    up: bool,
    /// Bytes per millisecond in each direction. What is too much waits.
    rate: f64,
    wires: [VecDeque<(f64, Vec<u8>)>; 2],
}

impl Pair {
    fn new() -> Self {
        let ids = [Identity::generate().unwrap(), Identity::generate().unwrap()];
        let mut pair = Self {
            peers: [client(&ids[0], &ids[1]), client(&ids[1], &ids[0])],
            events: [vec![], vec![]],
            now: START,
            up: true,
            rate: f64::INFINITY,
            wires: Default::default(),
        };
        pair.run(200);
        assert!(pair.peers[0].is_peer_live(pair.id(1), pair.now));
        pair
    }

    /// Both sides have opened the name.
    fn open(kind: u8, name: &str) -> (Self, [u32; 2]) {
        let mut pair = Self::new();
        let numbers = [0, 1].map(|me| pair.open_at(me, kind, name));
        pair.run(1000);
        assert!(pair.both_opened(numbers), "{:?}", pair.events);
        (pair, numbers)
    }

    fn id(&self, peer: usize) -> Id {
        self.peers[peer].id()
    }

    fn open_at(&mut self, me: usize, kind: u8, name: &str) -> u32 {
        let config = config(self.id(1 - me), kind, name);
        self.peers[me]
            .open_named_channel(&config, self.now)
            .unwrap()
            .channel_id
    }

    fn send(&mut self, me: usize, number: u32, payload: &[u8]) -> WasmResult<SendMessageSummary> {
        let to = self.id(1 - me);
        self.peers[me].send_named(to, number, 1, payload, self.now)
    }

    fn run(&mut self, milliseconds: u64) {
        for step in 0..milliseconds / 10 {
            self.now += 10;
            for me in 0..2 {
                if step % 5 == 0 {
                    let summary = self.peers[me].tick(self.now).unwrap();
                    self.events[me].extend(summary.events);
                }
                let from = self.id(me);
                for packet in self.peers[me].drain_outbound() {
                    if self.up {
                        let free = self.wires[me].back().map_or(0.0, |&(free, _)| free);
                        let free = free.max(self.now as f64);
                        let done = free + packet.bytes.len() as f64 / self.rate;
                        self.wires[me].push_back((done, packet.bytes));
                    }
                }
                while let Some((_, bytes)) =
                    self.wires[me].pop_front_if(|&mut (done, _)| done <= self.now as f64)
                {
                    let peer = &mut self.peers[1 - me];
                    match peer.ingest_datagram(Some(from), &bytes, self.now) {
                        Ok(summary) => self.events[1 - me].extend(summary.events),
                        // This side has not opened the name, or has left.
                        Err(error) => {
                            assert!(["denied", "authentication"].contains(&error.machine_code()))
                        }
                    }
                }
            }
        }
    }

    fn received(&mut self, me: usize) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.peers[me].recv_message())
            .map(|message| message.payload)
            .collect()
    }

    fn opened(&self, me: usize, number: u32) -> bool {
        self.events[me].iter().any(|event| {
            matches!(event, MeshEvent::ChannelOpened { scope: 0, channel_id, .. }
                if *channel_id == number)
        })
    }

    fn both_opened(&self, numbers: [u32; 2]) -> bool {
        self.opened(0, numbers[0]) && self.opened(1, numbers[1])
    }

    fn delivered(&self, me: usize) -> usize {
        let count = |event: &MeshEvent| match event {
            MeshEvent::MessagesDelivered { count, .. } => *count,
            _ => 0,
        };
        self.events[me].iter().map(count).sum()
    }

    fn failure(&self, me: usize) -> Option<&'static str> {
        self.events[me].iter().find_map(|event| match event {
            MeshEvent::ChannelFailed { error, .. } => Some(*error),
            MeshEvent::ChannelStalled { .. } => Some("stalled"),
            MeshEvent::ChannelClosed { .. } => Some("closed"),
            _ => None,
        })
    }
}

#[test]
fn messages_pass_under_a_name_without_a_granted_scope() {
    for kind in [
        ChannelKind::Messages,
        ChannelKind::Service,
        ChannelKind::Stream,
        ChannelKind::File,
        ChannelKind::Rpc,
    ] {
        let (mut pair, numbers) = Pair::open(kind as u8, "documents");
        let large = vec![7; MAX_MESSAGE];
        for (me, &number) in numbers.iter().enumerate() {
            for payload in [&b"hello"[..], &[], &large] {
                pair.send(me, number, payload).unwrap();
            }
        }
        pair.run(1000);
        for (me, &number) in numbers.iter().enumerate() {
            let message = pair.peers[me].recv_message().unwrap();
            assert_eq!(message.peer_id, pair.id(1 - me));
            assert_eq!(
                (message.scope, message.channel_id),
                (None, number),
                "{kind:?}"
            );
            assert_eq!(message.payload, b"hello");
            assert_eq!(pair.received(me), [vec![], large.clone()]);
            assert_eq!(pair.delivered(me), 3);
        }
        // One larger than the other side would take.
        let error = pair.send(0, numbers[0], &[0; MAX_MESSAGE + 1]).unwrap_err();
        assert_eq!(error.machine_code(), "packet");

        let to = pair.id(1);
        pair.peers[0].close_named(to, numbers[0], pair.now);
        pair.run(100);
        assert_eq!(pair.failure(1), Some("closed"));
        for (me, &number) in numbers.iter().enumerate() {
            assert_eq!(pair.peers[me].named.len(), 0);
            let error = pair.send(me, number, b"late").unwrap_err();
            assert_eq!(error.machine_code(), "state");
        }
        // The name is free again.
        assert_ne!(pair.open_at(0, kind as u8, "documents"), numbers[0]);
    }
}

#[test]
fn a_scope_is_open_only_while_a_name_uses_it() {
    let (mut pair, numbers) = Pair::open(MESSAGES, "0");
    let scope = scope_of(ChannelKind::Messages, "0");
    // This name has the same scope.
    assert_eq!(scope, scope_of(ChannelKind::Messages, "20"));
    let second = pair.open_at(0, MESSAGES, "20");
    let peer = pair.id(1);
    assert!(pair.peers[0].mesh.has_app_scope(peer, scope));
    pair.peers[0].close_named(peer, numbers[0], pair.now);
    assert!(pair.peers[0].mesh.has_app_scope(peer, scope));
    pair.peers[0].close_named(peer, second, pair.now);
    assert!(!pair.peers[0].mesh.has_app_scope(peer, scope));

    // What the application granted stays, and what it revokes does not stop
    // the names.
    pair.peers[0].grant_app_scope(peer, scope).unwrap();
    let again = pair.open_at(0, MESSAGES, "0");
    pair.peers[0].revoke_app_scope(peer, scope);
    assert!(pair.peers[0].mesh.has_app_scope(peer, scope));
    pair.peers[0].grant_app_scope(peer, scope).unwrap();
    pair.peers[0].close_named(peer, again, pair.now);
    assert!(pair.peers[0].mesh.has_app_scope(peer, scope));
}

#[test]
fn a_name_and_a_raw_channel_never_share_a_scope() {
    let (mut pair, _) = Pair::open(MESSAGES, "documents");
    let scope = scope_of(ChannelKind::Messages, "documents");
    let ids = [pair.id(0), pair.id(1)];
    let profile = ChannelProfileConfig::default();
    let open = |pair: &mut Pair, me: usize| {
        pair.peers[me].open_channel(ids[1 - me], scope, 5, profile, pair.now)
    };
    assert_eq!(open(&mut pair, 0).unwrap_err().machine_code(), "state");

    // Side 0 has no name open any more, so it can. Side 1 did not grant the
    // scope to raw channels, and then its own name still has it.
    let number = *pair.peers[0].named.open.keys().next().unwrap();
    pair.peers[0].close_named(ids[1], number, pair.now);
    pair.peers[0].drain_outbound();
    pair.peers[0].grant_app_scope(ids[1], scope).unwrap();
    open(&mut pair, 0).unwrap();
    for _ in 0..2 {
        for packet in pair.peers[0].drain_outbound() {
            let result = pair.peers[1].ingest_datagram(Some(ids[0]), &packet.bytes, pair.now);
            assert_eq!(result.unwrap_err().machine_code(), "denied");
        }
        assert!(!pair.peers[1].has_raw_channel(ids[0], scope));
        pair.peers[1].grant_app_scope(ids[0], scope).unwrap();
        pair.now += 300;
        pair.peers[0].tick(pair.now).unwrap();
    }
    // The other way round.
    let error = pair.peers[0]
        .open_named_channel(&config(ids[1], MESSAGES, "documents"), pair.now)
        .unwrap_err();
    assert_eq!(error.machine_code(), "state");
}

#[test]
fn a_passive_channel_waits_and_an_active_one_finds_it() {
    let mut pair = Pair::new();
    let mut waiting = config(pair.id(0), RPC, "history");
    waiting.passive = true;
    let server = pair.peers[1]
        .open_named_channel(&waiting, pair.now)
        .unwrap();
    pair.run(60_000);
    assert!(!pair.opened(1, server.channel_id) && pair.failure(1).is_none());
    let error = pair.send(1, server.channel_id, b"early").unwrap_err();
    assert_eq!(error.machine_code(), "unavailable");

    let caller = pair.open_at(0, RPC, "history");
    pair.run(1000);
    assert!(pair.opened(0, caller) && pair.opened(1, server.channel_id));
    pair.send(0, caller, b"call").unwrap();
    pair.run(100);
    assert_eq!(pair.received(1), [b"call"]);
}

#[test]
fn an_idle_channel_survives_another_path_and_a_busy_one_says_what_is_uncertain() {
    for me in 0..2 {
        let (mut pair, numbers) = Pair::open(MESSAGES, "documents");
        pair.send(me, numbers[me], b"before").unwrap();
        pair.run(200);
        pair.events = Default::default();
        let peer = pair.id(1 - me);
        assert!(pair.peers[me].reset_peer_path(peer, pair.now).is_empty());
        // Nothing is accepted before the channel is ready again.
        let error = pair.send(me, numbers[me], b"early").unwrap_err();
        assert_eq!(error.machine_code(), "unavailable");
        pair.run(8000);
        assert!(pair.both_opened(numbers), "{:?}", pair.events);
        for (me, &number) in numbers.iter().enumerate() {
            assert_eq!(pair.failure(me), None);
            pair.send(me, number, b"after").unwrap();
        }
        pair.run(500);
        assert_eq!(pair.received(me), [b"after"]);
        assert_eq!(pair.received(1 - me), [&b"before"[..], b"after"]);

        // The same with a message that nobody has confirmed.
        pair.up = false;
        pair.send(me, numbers[me], b"uncertain").unwrap();
        pair.run(50);
        pair.up = true;
        let events = pair.peers[me].reset_peer_path(peer, pair.now);
        assert!(
            matches!(
                events[..],
                [MeshEvent::ChannelFailed {
                    error: "delivery_uncertain",
                    scope: 0,
                    ..
                }]
            ),
            "{events:?}"
        );
        // The other side was idle and waits for the name to be opened again.
        let again = pair.open_at(me, MESSAGES, "documents");
        pair.events = Default::default();
        pair.run(8000);
        assert!(pair.opened(me, again) && pair.opened(1 - me, numbers[1 - me]));
        assert!(pair.received(1 - me).is_empty());
    }
}

#[test]
fn nothing_is_accepted_for_a_silent_peer() {
    for kind in [MESSAGES, ChannelKind::Latest as u8] {
        let (mut pair, numbers) = Pair::open(kind, "documents");
        pair.up = false;
        pair.run(31_000);
        let error = pair.send(0, numbers[0], b"nobody listens").unwrap_err();
        assert_eq!(error.machine_code(), "unavailable");
        pair.up = true;
        pair.run(8000);
        pair.send(0, numbers[0], b"back").unwrap();
        pair.run(100);
        assert_eq!(pair.received(1), [b"back"]);
        assert_eq!((pair.failure(0), pair.failure(1)), (None, None));
    }
}

#[test]
fn calls_end_with_their_channel() {
    // The other side starts again and only waits for calls.
    let (mut pair, numbers) = Pair::open(RPC, "history");
    pair.events = Default::default();
    let peer = pair.id(0);
    pair.peers[1].forget_named(peer);
    let mut waiting = config(peer, RPC, "history");
    waiting.passive = true;
    pair.peers[1]
        .open_named_channel(&waiting, pair.now)
        .unwrap();
    pair.run(1000);
    assert!(pair.failure(0).is_none());
    // The first word about any call is answered, and nobody waits for nothing.
    pair.send(0, numbers[0], b"still there?").unwrap();
    pair.run(100);
    assert_eq!(pair.failure(0), Some("state"));

    let (mut pair, _) = Pair::open(RPC, "history");
    let peer = pair.id(1);
    let events = pair.peers[0].reset_peer_path(peer, pair.now);
    assert!(matches!(
        events[..],
        [MeshEvent::ChannelFailed { error: "state", .. }]
    ));
}

#[test]
fn a_message_that_nobody_confirms_ends_the_channel() {
    let (mut pair, numbers) = Pair::open(MESSAGES, "documents");
    pair.up = false;
    pair.send(0, numbers[0], b"lost").unwrap();
    pair.run(29_000);
    assert!(pair.failure(0).is_none());
    pair.run(2000);
    assert_eq!(pair.failure(0), Some("stalled"));
    assert_eq!(pair.failure(1), None);
}

#[test]
fn updates_have_a_time_limit_and_are_never_repeated() {
    for kind in [
        ChannelKind::Datagram,
        ChannelKind::Sequenced,
        ChannelKind::Latest,
    ] {
        let mut pair = Pair::new();
        let numbers = [0, 1].map(|me| {
            let mut config = config(pair.id(1 - me), kind as u8, "cursor");
            config.ttl_ms = 300;
            pair.peers[me]
                .open_named_channel(&config, pair.now)
                .unwrap()
        });
        pair.run(1000);
        let number = numbers[0].channel_id;
        pair.send(0, number, b"in time").unwrap();
        pair.run(20);
        let message = pair.peers[1].recv_message().unwrap();
        assert_eq!(message.payload, b"in time");
        assert!(message.expires_ms > pair.now && message.expires_ms <= pair.now + 300);
        assert!(!message.is_mutation);

        pair.send(0, number, b"too late").unwrap();
        let late = pair.peers[0].drain_outbound();
        pair.now += 300;
        for packet in late {
            let from = pair.id(0);
            pair.peers[1]
                .ingest_datagram(Some(from), &packet.bytes, pair.now)
                .unwrap();
        }
        assert!(pair.received(1).is_empty());

        pair.up = false;
        pair.send(0, number, b"lost").unwrap();
        pair.run(100);
        pair.up = true;
        pair.run(5000);
        assert!(pair.received(1).is_empty());
        assert_eq!(
            pair.send(0, number, &[0; 1201]).unwrap_err().machine_code(),
            "packet"
        );
    }
    let pair = Pair::new();
    let mut limits = config(pair.id(1), ChannelKind::Latest as u8, "cursor");
    let mut peer = pair.peers.into_iter().next().unwrap();
    limits.ttl_ms = MAX_TTL_MS + 1;
    assert!(peer.open_named_channel(&limits, START).is_err());
    (limits.kind, limits.ttl_ms) = (MESSAGES, 1);
    assert!(peer.open_named_channel(&limits, START).is_err());
}

#[test]
fn a_slow_reader_makes_the_peer_wait() {
    let (mut pair, numbers) = Pair::open(MESSAGES, "documents");
    let peer = pair.id(0);
    let (all, message) = (usize::from(MAX_WINDOW), vec![1; MAX_MESSAGE]);
    pair.peers[1]
        .set_named_unread(peer, numbers[1], all, pair.now)
        .unwrap();
    // What the sender already had the credit for still arrives.
    let mut sent = 0;
    for _ in 0..200 {
        sent += usize::from(pair.send(0, numbers[0], &message).is_ok());
        pair.run(50);
    }
    let held = pair.received(1).len();
    assert!(held <= all * 1200 / MAX_MESSAGE + 1 && held < sent);
    pair.run(5000);
    assert!(pair.received(1).is_empty());

    // The news that there is room again is repeated until it arrives.
    pair.up = false;
    pair.peers[1]
        .set_named_unread(peer, numbers[1], 0, pair.now)
        .unwrap();
    pair.run(600);
    pair.up = true;
    pair.run(20_000);
    assert_eq!(pair.received(1).len(), sent - held);
    assert_eq!(pair.delivered(0), sent);
}

#[test]
fn a_slow_reader_still_makes_the_peer_wait_after_the_path_changed() {
    // Either side can be slow, open the session, and notice the change first.
    for (opens, notices) in [(true, 0), (true, 1), (false, 0), (false, 1)] {
        let (mut pair, numbers) = Pair::open(MESSAGES, "documents");
        let slow = usize::from((pair.id(0) < pair.id(1)) != opens);
        let peer = pair.id(1 - slow);
        let window = usize::from(MAX_WINDOW);
        pair.peers[slow]
            .set_named_unread(peer, numbers[slow], window, pair.now)
            .unwrap();
        for _ in 0..3 {
            pair.events = Default::default();
            let other = pair.id(1 - notices);
            pair.peers[notices].reset_peer_path(other, pair.now);
            pair.run(8000);
            assert!(pair.both_opened(numbers), "{:?}", pair.events);
            // The slow side can still send.
            pair.send(slow, numbers[slow], b"hello").unwrap();
            pair.run(500);
            assert_eq!(pair.received(1 - slow), [b"hello"]);
        }

        let message = vec![1; MAX_MESSAGE];
        pair.send(1 - slow, numbers[1 - slow], &message).unwrap();
        pair.run(5000);
        assert!(pair.received(slow).is_empty(), "{opens} {notices}");
        pair.peers[slow]
            .set_named_unread(peer, numbers[slow], 0, pair.now)
            .unwrap();
        pair.run(5000);
        assert_eq!(pair.received(slow), [message]);
        assert_eq!((pair.failure(0), pair.failure(1)), (None, None));
    }
}

#[test]
fn a_slow_link_delays_messages_and_never_ends_the_channel() {
    // An uplink that queues whatever it gets, in KiB per second, and how much of
    // it messages should use. The slowest one repeats frames before their time.
    for (rate, use_at_least) in [(48, 0.8), (24, 0.5)] {
        let (mut pair, numbers) = Pair::open(MESSAGES, "documents");
        pair.rate = f64::from(rate) * 1.024;
        let (message, mut sent, mut refused) = (vec![3; MAX_MESSAGE], 0, 0);
        for _ in 0..1800 {
            match pair.send(0, numbers[0], &message) {
                Ok(_) => sent += 1,
                Err(error) => {
                    assert_eq!(error.machine_code(), "capacity");
                    refused += 1;
                }
            }
            pair.run(100);
        }
        assert_eq!(pair.failure(0), None, "{rate}");
        let ideal = f64::from(rate) * 180.0 / 64.0;
        assert!(
            refused > sent && sent as f64 > ideal * use_at_least,
            "{rate}: {sent}"
        );
        pair.run(40_000);
        assert_eq!((pair.delivered(0), pair.received(1).len()), (sent, sent));
    }
}

#[test]
fn a_client_that_leaves_says_goodbye_on_every_channel() {
    let (mut pair, numbers) = Pair::open(MESSAGES, "documents");
    let other = [0, 1].map(|me| pair.open_at(me, RPC, "history"));
    let alone = pair.open_at(0, MESSAGES, "alone");
    pair.run(1000);
    assert!(pair.opened(1, other[1]) && !pair.opened(0, alone));
    pair.peers[0].farewell(pair.now).unwrap();
    assert_eq!(pair.peers[0].named.len(), 0);
    pair.run(20);
    let closed = pair.events[1].iter().filter_map(|event| match event {
        MeshEvent::ChannelClosed { channel_id, .. } => Some(*channel_id),
        _ => None,
    });
    assert_eq!(closed.collect::<Vec<_>>(), [numbers[1], other[1]]);
}

#[test]
fn a_client_holds_a_limited_number_of_channels() {
    let mut pair = Pair::new();
    let peer = pair.id(1);
    for number in 0..MAX_WASM_CHANNELS {
        pair.open_at(0, MESSAGES, &format!("name-{number}"));
    }
    let more = pair.peers[0].open_named_channel(&config(peer, MESSAGES, "more"), pair.now);
    assert_eq!(more.unwrap_err().machine_code(), "capacity");
    let twice = pair.peers[0].open_named_channel(&config(peer, MESSAGES, "name-1"), pair.now);
    assert_eq!(twice.unwrap_err().machine_code(), "state");
    pair.run(100);
    pair.peers[0].remove_contact(peer).unwrap();
    assert_eq!(pair.peers[0].named.len(), 0);
    assert!(pair.peers[0].named.routes.is_empty());
}

/// An authenticated peer that sends what it likes, and its victim.
struct Attack {
    victim: WasmMesh,
    number: u32,
    mesh: Mesh,
    /// The attacker's own end, which knows both open identifiers.
    channel: Channel,
    now: u64,
}

impl Attack {
    fn new(kind: ChannelKind) -> Self {
        let ids = [Identity::generate().unwrap(), Identity::generate().unwrap()];
        let [me, attacker] = &ids;
        let mut victim = client(me, attacker);
        let ports = PortPlan::default();
        let contact = Contact {
            name: "Victim".into(),
            card: me.contact(),
            access: Access::Full,
            automatic: false,
            endpoint: Some(ports.switch_marker()),
            via: None,
            meet: None,
        };
        let settings = MeshConfig {
            address_plan: AddressPlan::default(),
            port_plan: ports,
            app_domain: victim.app_domain(),
            relay: false,
            local_discovery: false,
            offline_window: Duration::ZERO,
        };
        let secret = Identity::from_secret(*attacker.storage_key()).unwrap();
        let mesh = Mesh::new(secret, vec![contact], settings).unwrap();
        let number = victim
            .open_named_channel(&config(attacker.id, kind as u8, "documents"), START)
            .unwrap()
            .channel_id;
        let stream = (kind == ChannelKind::Stream).then_some(3);
        let binding = Binding::new(kind, "documents", stream).unwrap();
        let channel = Channel::new(attacker.id, me.id, 0, binding, 64, false).unwrap();
        let mut attack = Self {
            victim,
            number,
            mesh,
            channel,
            now: START,
        };
        for _ in 0..40 {
            attack.exchange();
        }
        assert!(attack.channel.ready() && attack.ready());
        attack
    }

    fn ready(&self) -> bool {
        let named = self.victim.named.open.get(&self.number);
        named.is_some_and(|named| named.channel.ready())
    }

    fn scope(&self) -> AppScope {
        self.channel.binding().scope()
    }

    /// Seal any bytes as this peer and hand them to the victim.
    fn inject(&mut self, scope: AppScope, packet: &[u8]) -> WasmResult<Vec<MeshEvent>> {
        const CHANNEL_TAG: u8 = 11;
        let plain = [&[CHANNEL_TAG, scope.wire_tag()], packet].concat();
        let (to, now) = (self.victim.id(), instant_from_ms(self.now));
        let Datagram(_, bytes) = self.mesh.seal_unchecked(to, &plain, now).unwrap();
        let from = Some(self.mesh.id());
        let summary = self.victim.ingest_datagram(from, &bytes, self.now)?;
        Ok(summary.events)
    }

    /// One tick of both sides, as the protocol has it.
    fn exchange(&mut self) {
        self.now += 50;
        let (now, scope) = (instant_from_ms(self.now), self.scope());
        self.victim.tick(self.now).unwrap();
        let marker = PortPlan::default().switch_marker();
        let mut to_victim: Vec<Vec<u8>> = self.mesh.tick(now).into_iter().map(|d| d.1).collect();
        let (mut out, mut buffer) = (Output::default(), [0; routed::MAX_ENCODED_PACKET]);
        let mut packets = Vec::from_iter(self.channel.probe(now));
        packets.extend(self.channel.tick(now, &mut out).unwrap());
        for _ in 0..8 {
            for bytes in std::mem::take(&mut to_victim) {
                let from = Some(self.mesh.id());
                self.victim.ingest_datagram(from, &bytes, self.now).unwrap();
            }
            for packet in std::mem::take(&mut packets) {
                // Fails until the peers have shaken hands.
                let to = self.victim.id();
                self.mesh.grant_app_scope(to, scope).unwrap();
                if let Ok((Datagram(_, bytes), _)) =
                    self.mesh.send_channel_frame(to, scope, &packet, now)
                {
                    to_victim.push(bytes);
                }
            }
            for datagram in self.victim.drain_outbound() {
                match self.mesh.receive(marker, &datagram.bytes, now).unwrap() {
                    Action::Send(Datagram(_, reply)) => to_victim.push(reply),
                    Action::Channel { body, .. } => {
                        let step =
                            self.channel
                                .receive(&body, 0, now, || Ok(self.now), 64, &mut out);
                        match step.unwrap() {
                            Step::Reply(reply) | Step::Paired(reply) => packets.push(reply),
                            Step::Frame { acknowledge, .. } => {
                                if acknowledge {
                                    let length =
                                        self.channel.acknowledge_into(&mut buffer).unwrap();
                                    packets.push(buffer[..length].to_vec());
                                }
                                for (sequence, _) in out.frames.drain(..) {
                                    let length =
                                        self.channel.transmit_into(sequence, now, &mut buffer);
                                    if let Some(length) = length.unwrap() {
                                        packets.push(buffer[..length].to_vec());
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// A message that the victim would accept.
    fn message(&mut self, payload: &[u8]) -> Vec<u8> {
        let (now, mut out) = (instant_from_ms(self.now), Output::default());
        self.channel.send(1, payload, now, &mut out).unwrap();
        let mut buffer = [0; routed::MAX_ENCODED_PACKET];
        let sequence = out.frames[0].0;
        let length = self.channel.transmit_into(sequence, now, &mut buffer);
        buffer[..length.unwrap().unwrap()].to_vec()
    }

    /// Everything that a packet could make the victim keep.
    fn held(&self) -> (usize, usize, usize, usize) {
        (
            self.victim.named.len(),
            self.victim.named.routes.len(),
            self.victim.inbound_messages.len(),
            self.victim.pending_outbound.len(),
        )
    }
}

#[test]
fn malformed_and_oversized_envelopes_leave_no_trace() {
    let mut attack = Attack::new(ChannelKind::Messages);
    let scope = attack.scope();
    let valid = attack.message(b"a real message");
    let change = |at: usize, with: &[u8]| {
        let mut packet = valid.clone();
        packet[at..at + with.len()].copy_from_slice(with);
        packet
    };
    let mut hostile: Vec<Vec<u8>> = (0..62)
        .filter(|&length| length != 36 && length != 37)
        .map(|length| valid[..length].to_vec())
        .collect();
    hostile.extend([
        change(20, &[0; 8]),
        change(28, &[0; 8]),
        change(36, b"LNC2"),
        change(36, b"LND1\0\0\0\0\0\0\0\0"),
        change(40, &[2]),
        change(41, &[7]),
        change(42, &[0x80]),
    ]);
    // The largest packet that fits into a datagram, and one byte too many.
    for size in [routed::MAX_ENCODED_PACKET + 1, 1690 - 37 - 16 - 2] {
        let mut packet = valid.clone();
        packet.resize(size, 0);
        hostile.push(packet);
    }
    let held = attack.held();
    for packet in &hostile {
        let error = attack.inject(scope, packet).unwrap_err();
        assert!(matches!(error.machine_code(), "denied" | "packet"));
        assert_eq!(attack.held(), held);
    }
    // None of it hurt the channel.
    attack.inject(scope, &valid).unwrap();
    let message = attack.victim.recv_message().unwrap();
    assert_eq!(message.payload, b"a real message");
}

#[test]
fn envelopes_for_names_that_nobody_opened_reserve_nothing() {
    let mut attack = Attack::new(ChannelKind::Messages);
    let scope = attack.scope();
    let valid = attack.message(b"x");
    let held = attack.held();
    for n in 0..5000u32 {
        // Another route, with and without a body, in the scope that is open.
        let mut packet = valid.clone();
        packet[4..8].copy_from_slice(&n.to_be_bytes());
        if n % 2 == 0 {
            packet.truncate(36);
            packet[28..].fill(0);
        }
        attack.inject(scope, &packet).unwrap();
        assert_eq!(attack.held(), held);
    }
    // The right route in another scope is not the channel either.
    let other = AppScope::try_new(scope.wire_tag() ^ 1).unwrap();
    assert!(attack.inject(other, &valid).is_err());
    let peer = attack.mesh.id();
    attack.victim.grant_app_scope(peer, other).unwrap();
    attack.inject(other, &valid).unwrap();
    assert!(attack.victim.recv_message().is_none());
    // The application granted that scope, so the peer hears that nobody is
    // there. One answer for a frame, and none for anything else.
    assert_eq!(attack.victim.drain_outbound().len(), 1);
    let mut hello = valid[..36].to_vec();
    hello[28..].fill(0);
    attack.inject(other, &hello).unwrap();
    assert!(attack.victim.drain_outbound().is_empty());
}

#[test]
fn a_peer_that_breaks_the_rules_loses_the_channel_and_nothing_else() {
    // An update where only messages belong, and the reverse.
    let mut attack = Attack::new(ChannelKind::Messages);
    let message = attack.message(b"x");
    let update = named_update(&message[..36]);
    let scope = attack.scope();
    let events = attack.inject(scope, &update).unwrap();
    assert!(matches!(
        events[..],
        [MeshEvent::ChannelFailed {
            error: "packet",
            ..
        }]
    ));
    assert_eq!(attack.held().0, 0);
    let peer = attack.mesh.id();
    assert!(!attack.victim.mesh.has_app_scope(peer, scope));
    // The scope is closed with it. The peer itself stays connected.
    assert!(attack.inject(scope, &message).is_err());
    assert!(attack.victim.is_peer_live(peer, attack.now));

    let mut attack = Attack::new(ChannelKind::Latest);
    let scope = attack.scope();
    let mut buffer = [0; routed::MAX_ENCODED_PACKET];
    let length = attack.channel.update_into(b"x", 0, &mut buffer).unwrap();
    attack.inject(scope, &buffer[..length]).unwrap();
    assert_eq!(attack.victim.recv_message().unwrap().payload, b"x");
    let session = attack.channel.session().unwrap();
    let frame = leynet_core::channel::ChannelFrame {
        version: 1,
        kind: FrameKind::Data,
        flags: 1,
        channel_id: session.channel_id(),
        stream_id: 1,
        seq: session.last_sequence() + 1,
        ack_seq: 0,
        credit: 64,
        payload: b"x".to_vec(),
    };
    let packet = [&buffer[..36], &frame.encode().unwrap()].concat();
    let events = attack.inject(scope, &packet).unwrap();
    assert!(matches!(
        events[..],
        [MeshEvent::ChannelFailed {
            error: "packet",
            ..
        }]
    ));
    assert!(attack.victim.recv_message().is_none());
}

/// An update in the envelope of another packet.
fn named_update(envelope: &[u8]) -> Vec<u8> {
    let update = routed::Datagram {
        sequence: 1,
        expires_ms: 0,
        payload: b"forged",
    };
    [envelope, &update.encode().unwrap()].concat()
}

#[test]
fn damaged_packets_never_reach_the_application_or_grow_the_memory() {
    let kinds = [ChannelKind::Messages, ChannelKind::Latest, ChannelKind::Rpc];
    let mut random = 7u32;
    let mut next = |below: usize| {
        random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (random >> 8) as usize % below
    };
    let mut ended = 0;
    for round in 0..24 {
        let mut attack = Attack::new(kinds[round % kinds.len()]);
        let scope = attack.scope();
        let mut original = Vec::new();
        for n in 0..200u8 {
            if attack.channel.binding().kind().unreliable() {
                let mut buffer = [0; routed::MAX_ENCODED_PACKET];
                let length = attack
                    .channel
                    .update_into(&[n; 40], 0, &mut buffer)
                    .unwrap();
                original = buffer[..length].to_vec();
            } else if n < 4 {
                // The attacker sends no more before it hears back.
                original = attack.message(&[n; 40]);
            }
            let mut packet = original.clone();
            for _ in 0..1 + next(3) {
                let at = next(packet.len());
                packet[at] ^= 1 << next(8);
            }
            let _ = attack.inject(scope, &packet);
            let (channels, routes, messages, outbound) = attack.held();
            assert!(channels <= 1 && routes == channels && messages <= 201 && outbound <= 400);
            for message in &attack.victim.inbound_messages {
                assert!(message.payload.len() <= named::MAX_MESSAGE);
            }
            if channels == 0 {
                ended += 1;
                break;
            }
        }
    }
    assert!(ended > 0, "no damage was ever noticed");
}

#[test]
fn idle_gaps_between_bursts_do_not_collapse_named_send_window() {
    let (mut pair, numbers) = Pair::open(MESSAGES, "documents");
    let payload = vec![5u8; MAX_MESSAGE];

    // Sit idle for 10 seconds after opening before the first burst. Without
    // `note_active`, that 10s idle period would be divided into the first
    // throughput sample and collapse `bytes_per_second` to ~6.5 KiB/s.
    pair.run(10_000);
    let mut sent = 0;
    for _ in 0..4 {
        for _ in 0..4 {
            if pair.send(0, numbers[0], &payload).is_ok() {
                sent += 1;
            }
        }
        pair.run(30);
    }
    pair.run(200);
    assert_eq!(pair.delivered(0), sent);
    let named = pair.peers[0].named.open.get(&numbers[0]).unwrap();
    let warm_bw = named.window.bytes_per_second();
    assert!(
        warm_bw >= 3_000_000,
        "initial idle gap collapsed Wasm send window bandwidth to {warm_bw} B/s"
    );
    assert!(
        named.window.limit() >= 3 * MAX_MESSAGE,
        "initial idle gap collapsed Wasm send window limit to {} B",
        named.window.limit()
    );

    // Leave a tiny message tail, sit idle for another 10 seconds, then send
    // another burst; bandwidth and pipeline depth must remain healthy.
    pair.send(0, numbers[0], b"ping").unwrap();
    pair.run(100);
    pair.run(10_000);
    let mut burst = 0;
    for _ in 0..8 {
        if pair.send(0, numbers[0], &payload).is_ok() {
            burst += 1;
        }
    }
    assert!(
        burst >= 3,
        "expected pipeline window after idle gap, got only {burst} queued messages"
    );
    pair.run(200);
    assert_eq!(pair.delivered(0), sent + 1 + burst);
    assert_eq!(pair.received(1).len(), sent + 1 + burst);
    let after_bw = pair.peers[0]
        .named
        .open
        .get(&numbers[0])
        .unwrap()
        .window
        .bytes_per_second();
    assert!(
        after_bw >= 3_000_000,
        "post-idle burst collapsed Wasm bandwidth to {after_bw} B/s"
    );
}

use super::*;
use crate::channel::routed::MAX_ENCODED_PACKET;
use crate::channel::{ChannelFrame, FLAG_FIN_MESSAGE, FLAG_IS_MUTATION, VERSION};

const UNIX: u64 = 1_766_000_000_000;

fn binding(kind: ChannelKind, name: &str) -> Binding {
    let stream = (kind == ChannelKind::Stream).then_some(1);
    Binding::new(kind, name, stream).unwrap()
}

/// One end and everything that its application saw.
struct End {
    channel: Channel,
    slots: usize,
    out: Output,
    received: Vec<Message>,
    updates: Vec<Vec<u8>>,
    delivered: usize,
    dropped: usize,
    refused: usize,
    unknown: usize,
    /// Messages that were uncertain each time the peer opened the channel anew.
    restarts: Vec<usize>,
    over: Option<Result<()>>,
    /// Goes on whatever is wrong with the peer.
    stubborn: bool,
}

impl End {
    fn new(channel: Channel) -> Self {
        Self {
            channel,
            slots: usize::MAX,
            out: Output::default(),
            received: vec![],
            updates: vec![],
            delivered: 0,
            dropped: 0,
            refused: 0,
            unknown: 0,
            restarts: vec![],
            over: None,
            stubborn: false,
        }
    }

    /// Whatever the step asks for, as packets for the peer.
    fn answer(&mut self, packet: &[u8], now: Instant, unix: u64) -> Vec<Vec<u8>> {
        let mut replies = vec![];
        let revision = self.channel.revision();
        let step = self.channel.receive(
            packet,
            revision,
            now,
            || Ok(unix),
            self.slots,
            &mut self.out,
        );
        match step {
            Ok(Step::Reply(reply) | Step::Paired(reply)) => replies.push(reply),
            Ok(Step::Restarted { reply, uncertain }) => {
                self.restarts.push(uncertain);
                replies.push(reply);
            }
            Ok(Step::Frame {
                acknowledge,
                delivered,
                ..
            }) => {
                self.delivered += delivered;
                if acknowledge {
                    let mut buffer = [0; MAX_ENCODED_PACKET];
                    let length = self.channel.acknowledge_into(&mut buffer).unwrap();
                    replies.push(buffer[..length].to_vec());
                }
                self.received.append(&mut self.out.messages);
                replies.extend(self.frames(now));
            }
            Ok(Step::Update(update)) => self.updates.push(update.payload.to_vec()),
            Ok(Step::Dropped) => self.dropped += 1,
            Ok(Step::Full) => self.refused += 1,
            Ok(Step::Unknown) => self.unknown += 1,
            Ok(Step::Ignored) => {}
            Ok(Step::Closed(reply)) => {
                replies.extend(reply);
                self.over = Some(Ok(()));
            }
            Err(_) if self.stubborn => {}
            Err(error) => self.over = Some(Err(error)),
        }
        replies
    }

    fn frames(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut packets = vec![];
        for (sequence, _) in std::mem::take(&mut self.out.frames) {
            let mut buffer = [0; MAX_ENCODED_PACKET];
            if let Some(length) = self
                .channel
                .transmit_into(sequence, now, &mut buffer)
                .unwrap()
            {
                packets.push(buffer[..length].to_vec());
            }
        }
        packets
    }

    fn tick(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut packets = Vec::from_iter(self.channel.probe(now));
        packets.extend(self.channel.tick(now, &mut self.out).unwrap());
        packets.extend(self.frames(now));
        packets
    }

    fn send(&mut self, stream: u32, payload: &[u8], now: Instant) -> Result<Vec<Vec<u8>>> {
        self.channel.send(stream, payload, now, &mut self.out)?;
        Ok(self.frames(now))
    }

    fn update(&mut self, payload: &[u8], expires_ms: u64) -> Result<Vec<u8>> {
        let mut buffer = [0; MAX_ENCODED_PACKET];
        let length = self.channel.update_into(payload, expires_ms, &mut buffer)?;
        Ok(buffer[..length].to_vec())
    }
}

/// Two ends and the packets between them, in simulated time.
struct Link {
    ends: [End; 2],
    start: Instant,
    now: Instant,
    /// When each packet arrives, and at which end.
    flying: Vec<(Instant, usize, Vec<u8>)>,
    /// How many of all packets get lost, and how many arrive twice.
    lost_per_mille: u32,
    twice_per_mille: u32,
    random: u32,
}

fn id(end: usize) -> Id {
    Id::from_bytes([end as u8 + 1; 8])
}

fn open(end: usize, binding: &Binding, passive: bool) -> Channel {
    Channel::new(id(end), id(1 - end), 7, binding.clone(), 64, passive).unwrap()
}

impl Link {
    fn new(channels: [Channel; 2]) -> Self {
        let now = Instant::now();
        Self {
            ends: channels.map(End::new),
            start: now,
            now,
            flying: vec![],
            lost_per_mille: 0,
            twice_per_mille: 0,
            random: 1,
        }
    }

    /// Two ends that have agreed on a name.
    fn ready(kind: ChannelKind) -> Self {
        let binding = binding(kind, "documents");
        let mut link = Self::new([0, 1].map(|end| open(end, &binding, false)));
        link.run(500);
        assert!(link.ends.iter().all(|end| end.channel.ready()));
        link
    }

    fn unix(&self) -> u64 {
        UNIX + (self.now - self.start).as_millis() as u64
    }

    fn chance(&mut self, per_mille: u32) -> bool {
        self.random = self
            .random
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        (self.random >> 16) % 1000 < per_mille
    }

    fn fly(&mut self, from: usize, packets: impl IntoIterator<Item = Vec<u8>>) {
        for packet in packets {
            let copies = 1 + usize::from(self.chance(self.twice_per_mille));
            for _ in 0..copies {
                if !self.chance(self.lost_per_mille) {
                    // Later packets can overtake earlier ones.
                    let delay = 10 + u64::from(self.random >> 16) % 30;
                    let at = self.now + Duration::from_millis(delay);
                    self.flying.push((at, 1 - from, packet.clone()));
                }
            }
        }
    }

    fn send(&mut self, from: usize, stream: u32, payload: &[u8]) -> Result<()> {
        let packets = self.ends[from].send(stream, payload, self.now)?;
        self.fly(from, packets);
        Ok(())
    }

    fn run(&mut self, milliseconds: u64) {
        for step in 0..milliseconds / 5 {
            for end in 0..2 {
                if step % 10 == 0 && self.ends[end].over.is_none() {
                    let packets = self.ends[end].tick(self.now);
                    self.fly(end, packets);
                }
            }
            self.now += Duration::from_millis(5);
            let (due, later) = std::mem::take(&mut self.flying)
                .into_iter()
                .partition(|&(at, ..)| at <= self.now);
            self.flying = later;
            for (_, to, packet) in due {
                if self.ends[to].over.is_none() {
                    let replies = self.ends[to].answer(&packet, self.now, self.unix());
                    self.fly(to, replies);
                }
            }
        }
    }
}

#[test]
fn messages_arrive_once_and_in_order_over_a_bad_link() {
    for kind in [
        ChannelKind::Messages,
        ChannelKind::Service,
        ChannelKind::Stream,
        ChannelKind::File,
        ChannelKind::Rpc,
    ] {
        let binding = binding(kind, "documents");
        let mut link = Link::new([0, 1].map(|end| open(end, &binding, false)));
        (link.lost_per_mille, link.twice_per_mille) = (100, 100);
        link.random = 1 + kind as u32;
        link.run(10_000);
        let mut sent = [vec![], vec![]];
        for n in 0..60usize {
            for (from, sent) in sent.iter_mut().enumerate() {
                let (stream, size) = (n as u32 % 16 + 1, [0, 1, 1200, 1201, 20_000][n % 5]);
                let payload = vec![(n + from) as u8; size];
                link.send(from, stream, &payload).unwrap();
                sent.push(Message {
                    stream_id: stream,
                    payload,
                });
            }
            link.run(100);
        }
        link.run(20_000);
        for (from, sent) in sent.iter().enumerate() {
            assert!(link.ends[1 - from].received == *sent, "{kind:?}");
            assert_eq!(link.ends[from].delivered, sent.len());
            assert_eq!(link.ends[from].channel.uncertain(), 0);
            assert!(link.ends[from].restarts.is_empty() && link.ends[from].over.is_none());
        }
    }
}

#[test]
fn a_binding_needs_a_valid_name_and_only_streams_have_a_number() {
    use ChannelKind::*;
    let valid = |kind, name: &str, stream| Binding::new(kind, name, stream).is_ok();
    assert!(valid(Messages, "a", None) && valid(Messages, &"~".repeat(128), None));
    for name in ["", "two words", "line\n", "caf\u{e9}", &"a".repeat(129)] {
        assert!(!valid(Messages, name, None), "{name}");
    }
    assert!(valid(Stream, "a", Some(1)) && valid(Stream, "a", Some(u32::MAX)));
    assert!(!valid(Stream, "a", None) && !valid(Stream, "a", Some(0)));
    assert!(!valid(Messages, "a", Some(1)) && !valid(Rpc, "a", Some(1)));
    for purpose in 0..8 {
        assert_eq!(ChannelKind::try_from(purpose).unwrap() as u8, purpose);
    }
    assert!(ChannelKind::try_from(8).is_err());
}

#[test]
fn a_different_name_is_refused_even_on_the_same_route() {
    let first = binding(ChannelKind::Messages, "0");
    let second = binding(ChannelKind::Messages, "20");
    // These two share a scope, but not a route.
    assert_eq!(first.scope(), second.scope());
    assert_ne!(first.route(), second.route());
    let mut link = Link::new([open(0, &first, false), open(1, &second, false)]);
    link.run(500);
    assert!(matches!(link.ends[0].over, Some(Err(Error::Denied))));
    assert!(matches!(link.ends[1].over, Some(Err(Error::Denied))));

    // A hostile peer can choose the route freely. Then the names decide.
    for hostile in 0..2 {
        let mut ends = [0, 1].map(|end| open(end, &first, false));
        ends[hostile].driver.binding.bytes = second.bytes.clone();
        let mut link = Link::new(ends);
        link.ends[hostile].stubborn = true;
        link.run(500);
        let honest = &link.ends[1 - hostile];
        assert!(matches!(honest.over, Some(Err(Error::Denied))));
        assert!(!honest.channel.ready() && honest.received.is_empty());
    }
}

#[test]
fn a_passive_end_says_nothing_before_the_peer_does() {
    let binding = binding(ChannelKind::Rpc, "history");
    for passive in 0..2 {
        let mut link = Link::new([0, 1].map(|end| open(end, &binding, end == passive)));
        for _ in 0..100 {
            assert!(link.ends[passive].tick(link.now).is_empty());
            link.now += Duration::from_millis(100);
        }
        link.run(500);
        assert!(link.ends.iter().all(|end| end.channel.ready()));
    }
}

#[test]
fn a_channel_goes_on_after_the_peer_opened_it_again() {
    let name = binding(ChannelKind::Messages, "documents");
    for (end, uncertain) in [(0, 0), (1, 0), (0, 2), (1, 2)] {
        let mut link = Link::ready(ChannelKind::Messages);
        link.send(1 - end, 1, b"before").unwrap();
        link.run(500);
        // This end restarts, and nothing that is on its way arrives any more.
        for _ in 0..uncertain {
            link.send(1 - end, 1, b"uncertain").unwrap();
        }
        link.flying.clear();
        link.ends[end] = End::new(open(end, &name, false));
        link.run(1000);
        assert_eq!(link.ends[1 - end].restarts, [uncertain]);
        assert!(link.ends.iter().all(|end| end.channel.ready()));
        for from in 0..2 {
            link.send(from, 1, b"after").unwrap();
        }
        link.run(500);
        for end in &link.ends {
            assert_eq!(end.received.last().unwrap().payload, b"after");
            assert_eq!(end.channel.uncertain(), 0);
        }
        // Whatever was uncertain is not sent again.
        assert_eq!(link.ends[end].received.len(), 1);
    }
}

#[test]
fn restarts_during_an_outage_do_not_lock_the_channel() {
    let name = binding(ChannelKind::Messages, "documents");
    for (end, case) in (0..2).flat_map(|end| (0..3).map(move |case| (end, case))) {
        let mut link = Link::ready(ChannelKind::Messages);
        link.flying.clear();
        link.ends[end] = End::new(open(end, &name, false));
        // The peer answers two hellos. When the second one comes, it has already
        // given up what it answered to the first one.
        let [late, good] = [6, 0].map(|seconds| {
            let hello = link.ends[end].tick(link.now).remove(0);
            let answer = link.ends[1 - end].answer(&hello, link.now, UNIX).remove(0);
            link.now += Duration::from_secs(seconds);
            answer
        });
        let arriving = [vec![&late], vec![&good, &late, &good], vec![&good]];
        for answer in &arriving[case] {
            let mut packets = link.ends[end].answer(answer, link.now, UNIX);
            packets.extend(link.ends[end].tick(link.now));
            link.fly(end, packets);
            link.now += Duration::from_millis(300);
        }
        if case == 2 {
            // The peer starts again too, before it hears of that.
            link.flying.clear();
            link.ends[1 - end] = End::new(open(1 - end, &name, false));
        }
        link.run(2000);
        assert!(
            link.ends.iter().all(|end| end.channel.ready()),
            "{end} {case}"
        );
        for from in 0..2 {
            link.send(from, 1, b"after").unwrap();
            link.run(200);
            assert_eq!(link.ends[1 - from].received[0].payload, b"after");
        }
    }
}

#[test]
fn an_end_that_lost_the_channel_says_so() {
    let mut link = Link::ready(ChannelKind::Rpc);
    let name = binding(ChannelKind::Rpc, "documents");
    link.ends[1] = End::new(open(1, &name, true));
    link.run(500);
    assert_eq!(link.ends[0].unknown, 0);
    link.send(0, 1, b"call").unwrap();
    link.run(100);
    assert!(link.ends[0].unknown > 0);
    assert!(!link.ends[1].channel.ready() && link.ends[1].received.is_empty());
}

#[test]
fn a_goodbye_ends_both_sides_and_is_answered_once() {
    for end in 0..2 {
        let mut link = Link::ready(ChannelKind::Messages);
        let mut buffer = [0; MAX_ENCODED_PACKET];
        let length = link.ends[end].channel.close_into(&mut buffer).unwrap();
        let now = link.now;
        let answer = link.ends[1 - end].answer(&buffer[..length], now, UNIX);
        assert!(matches!(link.ends[1 - end].over, Some(Ok(()))));
        assert_eq!(answer.len(), 1);
        assert!(link.ends[end].channel.closes(&answer[0], now));
        assert!(!link.ends[end].channel.closes(b"LNE1", now));
        assert!(link.ends[end].send(1, b"late", now).is_err());
    }
    // There is nobody to say goodbye to yet.
    let name = binding(ChannelKind::Messages, "documents");
    let mut buffer = [0; MAX_ENCODED_PACKET];
    assert!(open(0, &name, false).close_into(&mut buffer).is_err());
}

#[test]
fn a_reader_without_room_gets_the_message_later() {
    let mut link = Link::ready(ChannelKind::Messages);
    link.ends[1].slots = 0;
    link.send(0, 1, b"patience").unwrap();
    link.run(1000);
    assert!(link.ends[1].refused > 1 && link.ends[1].received.is_empty());
    assert_eq!(link.ends[0].channel.uncertain(), 1);
    link.ends[1].slots = 1;
    link.run(5000);
    assert_eq!(link.ends[1].received[0].payload, b"patience");
    assert_eq!(link.ends[0].delivered, 1);
}

#[test]
fn a_slow_reader_still_holds_back_a_peer_that_opened_the_channel_again() {
    let name = binding(ChannelKind::Messages, "documents");
    // The end with the lower ID opens the session. Each of them can be slow.
    for slow in 0..2 {
        let mut link = Link::ready(ChannelKind::Messages);
        link.ends[slow].channel.set_unread(1000);
        link.flying.clear();
        link.ends[1 - slow] = End::new(open(1 - slow, &name, false));
        link.run(1000);
        assert_eq!(link.ends[slow].channel.unread(), 1000);
        // The names were compared, so the slow end can still send.
        link.send(slow, 1, b"from the slow end").unwrap();
        for n in 0..80 {
            link.send(1 - slow, 1, &[n]).unwrap();
        }
        link.run(3000);
        assert_eq!(link.ends[1 - slow].received.len(), 1);
        assert!(link.ends[slow].received.is_empty(), "{slow}");

        // Once it has read everything, the rest arrives.
        link.ends[slow].channel.set_unread(0);
        let mut buffer = [0; MAX_ENCODED_PACKET];
        let length = link.ends[slow].channel.acknowledge_into(&mut buffer);
        link.fly(slow, [buffer[..length.unwrap()].to_vec()]);
        link.run(3000);
        assert_eq!(link.ends[slow].received.len(), 80);
    }
}

#[test]
fn a_message_that_nobody_confirms_is_overdue() {
    let mut link = Link::ready(ChannelKind::Messages);
    link.lost_per_mille = 1000;
    link.send(0, 1, b"lost").unwrap();
    link.run(29_900);
    assert!(!link.ends[0].channel.overdue(link.now));
    link.run(100);
    assert!(link.ends[0].channel.overdue(link.now));
    assert!(!link.ends[1].channel.overdue(link.now));
}

#[test]
fn updates_expire_and_only_plain_ones_may_arrive_out_of_order() {
    for (kind, expected) in [
        (ChannelKind::Datagram, vec![2, 1, 3]),
        (ChannelKind::Sequenced, vec![2, 3]),
        (ChannelKind::Latest, vec![2, 3]),
    ] {
        let mut link = Link::ready(kind);
        let (now, unix) = (link.now, link.unix());
        let mut packets: Vec<_> = (1..=3u8)
            .map(|n| link.ends[0].update(&[n], 0).unwrap())
            .collect();
        packets.swap(0, 1);
        packets.push(link.ends[0].update(&[4], unix).unwrap());
        for packet in &packets {
            assert!(link.ends[1].answer(packet, now, unix).is_empty());
        }
        assert_eq!(link.ends[1].updates.concat(), expected);
        assert_eq!(link.ends[1].dropped, packets.len() - expected.len());
        // The one that expired does not count as the newest.
        let alive = link.ends[0].update(&[5], unix + 1).unwrap();
        link.ends[1].answer(&alive, now, unix);
        assert_eq!(link.ends[1].updates.last().unwrap(), &[5]);
        assert!(link.ends[0].update(&[0; 1200], 0).is_ok());
        assert!(matches!(
            link.ends[0].update(&[0; 1201], 0),
            Err(Error::Packet)
        ));
        assert!(matches!(
            link.ends[0].send(1, b"x", now),
            Err(Error::Packet)
        ));
    }
    let mut link = Link::ready(ChannelKind::Messages);
    assert!(matches!(link.ends[0].update(b"x", 0), Err(Error::Packet)));
}

/// An end that has agreed on the name, and then sends what it likes.
struct Hostile {
    link: Link,
    sequence: u32,
}

impl Hostile {
    fn new(kind: ChannelKind) -> Self {
        let mut link = Link::ready(kind);
        link.flying.clear();
        let session = link.ends[0].channel.session().unwrap();
        let sequence = session.last_sequence();
        Self { link, sequence }
    }

    fn frame(&self) -> ChannelFrame {
        let session = self.link.ends[0].channel.session().unwrap();
        ChannelFrame {
            version: VERSION,
            kind: FrameKind::Data,
            flags: FLAG_FIN_MESSAGE | FLAG_IS_MUTATION,
            channel_id: session.channel_id(),
            stream_id: 1,
            seq: self.sequence + 1,
            ack_seq: 0,
            credit: 64,
            payload: b"forged".to_vec(),
        }
    }

    /// What the honest end makes of a body in a valid envelope.
    fn inject(&mut self, body: &[u8]) -> &mut End {
        let packet = self.link.ends[0].channel.exchange.frame(body).unwrap();
        let (now, unix) = (self.link.now, self.link.unix());
        self.link.ends[1].answer(&packet, now, unix);
        &mut self.link.ends[1]
    }
}

#[test]
fn a_hostile_peer_ends_the_channel_without_reaching_the_application() {
    type Change = fn(&mut ChannelFrame);
    fn open(frame: &mut ChannelFrame, scope: AppScope) {
        (frame.kind, frame.flags) = (FrameKind::Open, 0);
        frame.payload = vec![1; 23];
        frame.payload[16] = scope.wire_tag();
    }
    let cases: [(&str, Change, &str); 9] = [
        ("stream 0", |f| f.stream_id = 0, "packet"),
        ("stream 17", |f| f.stream_id = 17, "packet"),
        ("another binding", |f| f.stream_id = BIND, "packet"),
        ("sequence 0", |f| f.seq = 0, "packet"),
        ("a skipped window", |f| f.seq += 64, "capacity"),
        (
            "an acknowledgement of nothing",
            |f| (f.kind, f.flags, f.ack_seq, f.payload) = (FrameKind::Ack, 0, 1000, vec![0; 8]),
            "packet",
        ),
        (
            "a cancelled stream",
            |f| (f.kind, f.flags) = (FrameKind::Cancel, 0),
            "state",
        ),
        (
            "another session",
            |f| open(f, binding(ChannelKind::Messages, "documents").scope()),
            "state",
        ),
        (
            "another scope",
            |f| open(f, binding(ChannelKind::Messages, "archive").scope()),
            "denied",
        ),
    ];
    for (name, change, code) in cases {
        let mut hostile = Hostile::new(ChannelKind::Messages);
        let mut frame = hostile.frame();
        change(&mut frame);
        let end = hostile.inject(&frame.encode().unwrap());
        assert!(
            matches!(&end.over, Some(Err(error)) if error.code() == code),
            "{name}: {:?}",
            end.over
        );
        assert!(end.received.is_empty(), "{name}");
    }

    // Each kind takes only its own records.
    let mut hostile = Hostile::new(ChannelKind::Messages);
    let update = Datagram {
        sequence: 1,
        expires_ms: 0,
        payload: b"forged",
    };
    let end = hostile.inject(&update.encode().unwrap());
    assert!(matches!(end.over, Some(Err(Error::Packet))) && end.updates.is_empty());
    for kind in [
        ChannelKind::Datagram,
        ChannelKind::Sequenced,
        ChannelKind::Latest,
    ] {
        let mut hostile = Hostile::new(kind);
        let frame = hostile.frame().encode().unwrap();
        let end = hostile.inject(&frame);
        assert!(matches!(end.over, Some(Err(Error::Packet))) && end.received.is_empty());
    }

    // The peer with the higher ID never opens the session.
    let mut link = Link::ready(ChannelKind::Messages);
    let mut frame = Hostile::new(ChannelKind::Messages).frame();
    frame.channel_id = link.ends[1].channel.session().unwrap().channel_id();
    (frame.kind, frame.flags, frame.payload) = (FrameKind::Open, 0, vec![1; 23]);
    let body = frame.encode().unwrap();
    let packet = link.ends[1].channel.exchange.frame(&body).unwrap();
    link.ends[0].answer(&packet, link.now, UNIX);
    assert!(matches!(link.ends[0].over, Some(Err(Error::State))));
}

#[test]
fn an_endless_message_is_refused_at_its_limit() {
    let mut hostile = Hostile::new(ChannelKind::Messages);
    let mut held = 0;
    loop {
        let mut frame = hostile.frame();
        (frame.flags, frame.payload) = (0, vec![7; MAX_FRAME_PAYLOAD]);
        hostile.sequence += 1;
        let end = hostile.inject(&frame.encode().unwrap());
        assert!(end.received.is_empty());
        if end.over.is_some() {
            assert!(matches!(end.over, Some(Err(Error::Packet))));
            break;
        }
        held += MAX_FRAME_PAYLOAD;
        assert!(held <= MAX_MESSAGE);
    }
    assert_eq!(held, MAX_MESSAGE / MAX_FRAME_PAYLOAD * MAX_FRAME_PAYLOAD);
}

#[test]
fn nothing_arrives_before_the_names_were_compared() {
    // A message in place of the binding.
    let name = binding(ChannelKind::Messages, "documents");
    let mut link = Link::new([0, 1].map(|end| open(end, &name, false)));
    link.ends[0].channel.driver.sent_binding = true;
    link.run(100);
    let now = link.now;
    let mut opening = Output::default();
    let driver = &mut link.ends[0].channel.driver;
    driver.sent_binding = false;
    let open = driver.tick(now, &mut opening.frames).unwrap().unwrap();
    let session = driver.session.as_mut().unwrap();
    let forged = session.send_message(1, b"forged", true, now).unwrap();
    for body in [&open, &forged[0]] {
        let packet = link.ends[0].channel.exchange.frame(body).unwrap();
        link.ends[1].answer(&packet, now, UNIX);
    }
    assert!(matches!(link.ends[1].over, Some(Err(Error::Denied))));
    assert!(link.ends[1].received.is_empty());

    // An early update is only dropped, because it can overtake the binding.
    let name = binding(ChannelKind::Datagram, "documents");
    let mut link = Link::new([0, 1].map(|end| open_silent(end, &name)));
    link.run(100);
    let update = Datagram {
        sequence: 9,
        expires_ms: 0,
        payload: b"early",
    };
    let body = update.encode().unwrap();
    let packet = link.ends[0].channel.exchange.frame(&body).unwrap();
    let now = link.now;
    link.ends[1].answer(&packet, now, UNIX);
    assert_eq!((link.ends[1].dropped, link.ends[1].updates.len()), (1, 0));
    assert!(link.ends[1].over.is_none());
    assert_eq!(link.ends[1].channel.newest, 0);
}

/// An end that pairs but never opens the session.
fn open_silent(end: usize, binding: &Binding) -> Channel {
    let mut channel = open(end, binding, false);
    channel.driver.sent_binding = true;
    channel
}

#[test]
fn a_flood_of_openings_cannot_replace_a_live_pair() {
    let mut link = Link::ready(ChannelKind::Messages);
    let name = binding(ChannelKind::Messages, "documents");
    let now = link.now;
    let mut last = vec![];
    for _ in 0..2000 {
        // Each one is a new open that never answers the challenge.
        let hello = open(0, &name, false).probe(now).unwrap();
        last = link.ends[1].answer(&hello, now, UNIX);
        assert_eq!(last.len(), 1);
    }
    assert!(link.ends[1].restarts.is_empty());
    // An answer to some other challenge does not help either.
    let stranger = End::new(open(0, &name, false)).answer(&last[0], now, UNIX);
    assert!(stranger.is_empty());
    for from in 0..2 {
        link.send(from, 1, b"still here").unwrap();
    }
    link.run(500);
    assert!(link.ends.iter().all(|end| end.received.len() == 1));
}

#[test]
fn packets_of_another_path_or_name_never_count() {
    let mut link = Link::ready(ChannelKind::Messages);
    let now = link.now;
    let packets = link.ends[0].send(1, b"old path", now).unwrap();
    let end = &mut link.ends[1];
    let revision = end.channel.revision() + 1;
    let step = end.channel.receive(
        &packets[0],
        revision,
        now,
        || Ok(UNIX),
        usize::MAX,
        &mut end.out,
    );
    assert!(matches!(step, Err(Error::State)));
    let other = binding(ChannelKind::Messages, "other");
    let hello = open(0, &other, false).probe(now).unwrap();
    end.answer(&hello, now, UNIX);
    assert!(matches!(end.over, Some(Err(Error::Denied))));
}

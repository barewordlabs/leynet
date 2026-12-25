//! Two ends of a named channel over a link that loses, repeats and reorders
//! packets, while either end may start again. Messages arrive once, in order and
//! intact, and no receipt is wrong. A hostile end may send any packet without
//! crashing the other.
#![no_main]
use leynet_core::{
    channel::{
        FrameKind,
        named::{Binding, Channel, ChannelKind, MAX_MESSAGE, Output, Step as Event},
        routed::MAX_ENCODED_PACKET,
    },
    identity::Id,
};
use libfuzzer_sys::{arbitrary, arbitrary::Arbitrary, fuzz_target};
use std::time::{Duration, Instant};

#[derive(Arbitrary, Debug)]
struct Input {
    kind: u8,
    window: u8,
    passive: bool,
    hostile: bool,
    steps: Vec<Step>,
}
#[derive(Arbitrary, Debug)]
enum Step {
    Send { side: bool, stream: u8, size: u16 },
    Deliver { side: bool, at: u8, keep: bool },
    Lose { side: bool, at: u8 },
    Wait(u8),
    Restart { side: bool },
    Close { side: bool },
    Forged { side: bool, bytes: Vec<u8> },
    Damaged { side: bool, at: u16, with: u8 },
}

struct End {
    channel: Channel,
    inbox: Vec<Vec<u8>>,
    /// Counts how often this end started anew. Each message says in which life it
    /// was sent, and which one it is.
    life: u16,
    sent: u16,
    confirmed: u16,
    /// The last life of the other end and how many of its messages came.
    heard: (u16, u16),
}

struct Link {
    ends: [End; 2],
    out: Output,
    packet: [u8; MAX_ENCODED_PACKET],
    now: Instant,
    hostile: bool,
}

const SLOTS: usize = 32;

impl Link {
    /// Takes a packet, with every reply on its way back. False if the end is over.
    fn receive(&mut self, side: usize, packet: &[u8]) -> bool {
        let [first, second] = &mut self.ends;
        let (end, other) = if side == 0 { (first, second) } else { (second, first) };
        let unreliable = end.channel.binding().kind().unreliable();
        let step = end.channel.receive(packet, 1, self.now, || Ok(1), SLOTS, &mut self.out);
        let mut messages = Vec::new();
        match step {
            Ok(Event::Reply(reply) | Event::Paired(reply)) => other.inbox.push(reply),
            Ok(Event::Restarted { reply, uncertain }) => {
                assert_eq!(uncertain, usize::from(end.sent - end.confirmed));
                other.inbox.push(reply);
                (end.life, end.sent, end.confirmed) = (end.life + 1, 0, 0);
                assert_eq!(end.channel.uncertain(), 0);
            }
            Ok(Event::Update(update)) => messages.push(update.payload.to_vec()),
            Ok(Event::Frame { kind, acknowledge, delivered }) => {
                assert!(delivered == 0 || kind == FrameKind::Ack);
                end.confirmed += delivered as u16;
                // Whatever counts as delivered has arrived.
                assert!(
                    self.hostile
                        || delivered == 0
                        || other.heard.0 == end.life && end.confirmed <= other.heard.1
                );
                messages.extend(self.out.messages.drain(..).map(|m| m.payload));
                if acknowledge {
                    let length = end.channel.acknowledge_into(&mut self.packet).expect("ack");
                    other.inbox.push(self.packet[..length].to_vec());
                }
                Self::transmit(end, other, &mut self.out, &mut self.packet, self.now);
            }
            Ok(Event::Closed(reply)) => {
                other.inbox.extend(reply);
                return false;
            }
            Ok(Event::Ignored | Event::Unknown | Event::Full | Event::Dropped) => {}
            Err(error) => {
                assert!(self.hostile, "an honest end was refused: {error:?}");
                return false;
            }
        }
        for message in messages {
            assert!(message.len() <= MAX_MESSAGE);
            if self.hostile {
                continue;
            }
            let number = |at: usize| u16::from_be_bytes([message[at], message[at + 1]]);
            let (life, index) = (number(0), number(2));
            assert!(message[4..].iter().all(|&byte| byte == index as u8));
            let (known, count) = end.heard;
            if unreliable {
                // Only plain datagrams may come twice or late.
                let plain = end.channel.binding().kind() == ChannelKind::Datagram;
                assert!(plain || life > known || life == known && index >= count);
            } else {
                // The next one of this life, or the first one of a new life.
                assert_eq!(index, if life == known { count } else { 0 });
                assert!(life >= known);
            }
            end.heard = (life, index + 1);
        }
        true
    }

    fn transmit(
        end: &mut End,
        other: &mut End,
        out: &mut Output,
        packet: &mut [u8],
        now: Instant,
    ) {
        for (sequence, _) in out.frames.drain(..) {
            if let Some(length) = end.channel.transmit_into(sequence, now, packet).expect("frame") {
                other.inbox.push(packet[..length].to_vec());
            }
        }
    }

    /// False if a channel gave up.
    fn wait(&mut self, time: Duration) -> bool {
        self.now += time;
        for side in 0..2 {
            let [first, second] = &mut self.ends;
            let (end, other) = if side == 0 { (first, second) } else { (second, first) };
            other.inbox.extend(end.channel.probe(self.now));
            match end.channel.tick(self.now, &mut self.out) {
                Ok(open) => other.inbox.extend(open),
                Err(_) => return false,
            }
            Self::transmit(end, other, &mut self.out, &mut self.packet, self.now);
        }
        true
    }

    fn send(&mut self, side: usize, stream: u32, size: usize) {
        let [first, second] = &mut self.ends;
        let (end, other) = if side == 0 { (first, second) } else { (second, first) };
        let mut data = vec![end.sent as u8; size.max(4)];
        data[..2].copy_from_slice(&end.life.to_be_bytes());
        data[2..4].copy_from_slice(&end.sent.to_be_bytes());
        if end.channel.binding().kind().unreliable() {
            if let Ok(length) = end.channel.update_into(&data, 0, &mut self.packet) {
                other.inbox.push(self.packet[..length].to_vec());
                (end.sent, end.confirmed) = (end.sent + 1, end.confirmed + 1);
            }
        } else if end.channel.send(stream, &data, self.now, &mut self.out).is_ok() {
            end.sent += 1;
            Self::transmit(end, other, &mut self.out, &mut self.packet, self.now);
        }
    }
}

fuzz_target!(|input: Input| {
    let kind = ChannelKind::try_from(input.kind % 8).expect("kind");
    let stream = (kind == ChannelKind::Stream).then_some(1);
    let binding = Binding::new(kind, "fuzz", stream).expect("binding");
    let window = u16::from(input.window).max(1);
    let ids = [1u8, 2].map(|n| Id::from_bytes([n; 8]));
    let open = |side: usize, passive: bool| {
        Channel::new(ids[side], ids[1 - side], 1, binding.clone(), window, passive).expect("channel")
    };
    let mut link = Link {
        ends: [0, 1].map(|side| End {
            channel: open(side, input.passive && side == 1),
            inbox: vec![],
            life: 1,
            sent: 0,
            confirmed: 0,
            heard: (0, 0),
        }),
        out: Output::default(),
        packet: [0; MAX_ENCODED_PACKET],
        now: Instant::now(),
        hostile: input.hostile,
    };
    // Most inputs start with both ends ready.
    if input.window % 4 != 0 {
        for _ in 0..8 {
            link.wait(Duration::from_millis(300));
            for _ in 0..4 {
                for side in 0..2 {
                    for packet in std::mem::take(&mut link.ends[side].inbox) {
                        link.receive(side, &packet);
                    }
                }
            }
        }
        assert!(link.ends.iter().all(|end| end.channel.ready()));
    }
    let mut alive = true;
    for step in input.steps.into_iter().take(256) {
        match step {
            Step::Send { side, stream, size } => {
                let largest = if kind.unreliable() { 1201 } else { 16384 };
                link.send(usize::from(side), u32::from(stream % 17), usize::from(size) % largest);
            }
            Step::Deliver { side, at, keep } => {
                let side = usize::from(side);
                let inbox = &mut link.ends[side].inbox;
                if !inbox.is_empty() {
                    let at = usize::from(at) % inbox.len();
                    let packet = if keep { inbox[at].clone() } else { inbox.remove(at) };
                    alive &= link.receive(side, &packet);
                }
            }
            Step::Lose { side, at } => {
                let inbox = &mut link.ends[usize::from(side)].inbox;
                if !inbox.is_empty() {
                    inbox.remove(usize::from(at) % inbox.len());
                }
            }
            Step::Wait(ms) => alive &= link.wait(Duration::from_millis(u64::from(ms) * 4)),
            // The new process has a new session, so nothing old arrives any more.
            Step::Restart { side } => {
                let side = usize::from(side);
                link.ends.iter_mut().for_each(|end| end.inbox.clear());
                let other = link.ends[1 - side].life;
                let end = &mut link.ends[side];
                end.channel = open(side, false);
                (end.life, end.sent, end.confirmed) = (end.life + 1, 0, 0);
                // It has heard nothing. The other end starts over, or has said
                // nothing since it did.
                end.heard = (other, 0);
            }
            Step::Close { side } if input.hostile => {
                let side = usize::from(side);
                if let Ok(length) = link.ends[side].channel.close_into(&mut link.packet) {
                    let goodbye = link.packet[..length].to_vec();
                    link.ends[1 - side].inbox.push(goodbye);
                }
            }
            Step::Forged { side, bytes } if input.hostile => {
                link.receive(usize::from(side), &bytes);
            }
            Step::Damaged { side, at, with } if input.hostile => {
                let side = usize::from(side);
                if let Some(mut packet) = link.ends[side].inbox.pop() {
                    let at = usize::from(at) % packet.len();
                    packet[at] ^= with;
                    link.receive(side, &packet);
                }
            }
            _ => {}
        }
        if !alive {
            return;
        }
        for end in &mut link.ends {
            end.inbox.truncate(4096);
        }
    }
    if input.hostile {
        return;
    }
    // A link that works again delivers the rest.
    for _ in 0..600 {
        if link.ends.iter().all(|end| end.channel.ready() && end.channel.uncertain() == 0) {
            return;
        }
        if !link.wait(Duration::from_millis(100)) {
            return;
        }
        for _ in 0..4 {
            for side in 0..2 {
                for packet in std::mem::take(&mut link.ends[side].inbox) {
                    if !link.receive(side, &packet) {
                        return;
                    }
                }
            }
        }
    }
    panic!("the ends never got ready or never confirmed everything");
});

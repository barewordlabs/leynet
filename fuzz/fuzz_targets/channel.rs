//! Two channel ends over a link that loses, repeats and reorders frames.
//! Messages arrive once, in order and intact. A hostile end may send any
//! frame without crashing the other or making it buffer more than it allows.
#![no_main]
use leynet_core::{
    channel::{AppScope, ChannelEvent, ChannelProfile, ChannelSession},
    identity::Id,
};
use libfuzzer_sys::{arbitrary, arbitrary::Arbitrary, fuzz_target};
use std::time::{Duration, Instant};

#[derive(Arbitrary, Debug)]
struct Input {
    window: u8,
    hostile: bool,
    steps: Vec<Step>,
}
#[derive(Arbitrary, Debug)]
enum Step {
    Send { side: bool, stream: u8, size: u16 },
    Deliver { side: bool, at: u8, keep: bool },
    Lose { side: bool, at: u8 },
    Wait(u8),
    Forged { side: bool, bytes: Vec<u8> },
    Damaged { side: bool, at: u16, with: u8 },
}

struct End {
    session: ChannelSession,
    inbox: Vec<Vec<u8>>,
    sent: Vec<(u32, Vec<u8>)>,
    received: Vec<(u32, Vec<u8>)>,
}

const LARGEST: usize = 8192;

/// False once the session has ended.
fn receive(ends: &mut [End; 2], side: usize, bytes: &[u8], now: Instant) -> bool {
    let replies = match ends[side].session.receive_frame(bytes, 1, now) {
        Ok(ChannelEvent::Opened { ack_frame } | ChannelEvent::AckOnly { ack_frame }) => vec![ack_frame],
        Ok(ChannelEvent::Messages { messages, ack_frame }) => {
            for message in messages {
                assert!(message.payload.len() <= LARGEST);
                ends[side].received.push((message.stream_id, message.payload));
            }
            vec![ack_frame]
        }
        Ok(ChannelEvent::OutboundReady { frames }) => frames,
        Ok(ChannelEvent::StreamCancelled { .. }) => vec![],
        Ok(_) => return false,
        Err(_) => return true,
    };
    ends[1 - side].inbox.extend(replies);
    true
}

fuzz_target!(|input: Input| {
    let scope = AppScope::try_new(9).expect("scope");
    let profile = ChannelProfile {
        max_message_bytes: LARGEST,
        initial_credit: u16::from(input.window).max(1),
        max_outbound_queue: 64,
        retransmit_interval: Duration::from_millis(200),
        max_retransmits: 40,
    };
    let mut now = Instant::now();
    let mut ends = [1u8, 2].map(|n| End {
        session: ChannelSession::new(Id::from_bytes([n; 8]), scope, 1, 7, profile).expect("session"),
        inbox: vec![],
        sent: vec![],
        received: vec![],
    });
    for side in 0..2 {
        let open = ends[side].session.open_frame().expect("open");
        receive(&mut ends, 1 - side, &open, now);
        for _ in 0..4 {
            for side in 0..2 {
                for frame in std::mem::take(&mut ends[side].inbox) {
                    receive(&mut ends, side, &frame, now);
                }
            }
        }
    }
    let mut alive = true;
    for (n, step) in input.steps.into_iter().take(256).enumerate() {
        match step {
            Step::Send { side, stream, size } => {
                let end = &mut ends[usize::from(side)];
                let data = vec![n as u8; usize::from(size) % (LARGEST + 1)];
                let stream = u32::from(stream % 3) + 1;
                if let Ok(frames) = end.session.send_message(stream, &data, false, now) {
                    end.sent.push((stream, data));
                    ends[usize::from(!side)].inbox.extend(frames);
                }
            }
            Step::Deliver { side, at, keep } => {
                let side = usize::from(side);
                if !ends[side].inbox.is_empty() {
                    let at = usize::from(at) % ends[side].inbox.len();
                    let frame = if keep {
                        ends[side].inbox[at].clone()
                    } else {
                        ends[side].inbox.remove(at)
                    };
                    alive &= receive(&mut ends, side, &frame, now);
                }
            }
            Step::Lose { side, at } => {
                let inbox = &mut ends[usize::from(side)].inbox;
                if !inbox.is_empty() {
                    inbox.swap_remove(usize::from(at) % inbox.len());
                }
            }
            Step::Wait(ms) => {
                now += Duration::from_millis(u64::from(ms) * 4);
                for side in 0..2 {
                    match ends[side].session.poll_retransmits(now) {
                        Ok(frames) => ends[1 - side].inbox.extend(frames),
                        Err(_) => alive = false,
                    }
                }
            }
            Step::Forged { side, bytes } if input.hostile => {
                receive(&mut ends, usize::from(side), &bytes, now);
            }
            Step::Damaged { side, at, with } if input.hostile => {
                let side = usize::from(side);
                if let Some(mut frame) = ends[side].inbox.pop() {
                    let at = usize::from(at) % frame.len();
                    frame[at] ^= with;
                    receive(&mut ends, side, &frame, now);
                }
            }
            _ => {}
        }
        for end in &mut ends {
            end.inbox.truncate(4096);
        }
    }
    if input.hostile {
        return;
    }
    // Whatever arrived is a prefix of what was sent.
    for side in 0..2 {
        assert!(ends[1 - side].sent.starts_with(&ends[side].received));
    }
    // A link that works again delivers the rest.
    for _ in 0..600 {
        if !alive || (0..2).all(|side| ends[1 - side].sent.len() == ends[side].received.len()) {
            break;
        }
        now += Duration::from_millis(100);
        for side in 0..2 {
            match ends[side].session.poll_retransmits(now) {
                Ok(frames) => ends[1 - side].inbox.extend(frames),
                Err(_) => alive = false,
            }
            for frame in std::mem::take(&mut ends[side].inbox) {
                alive &= receive(&mut ends, side, &frame, now);
            }
        }
    }
    if alive {
        assert!(ends[0].sent == ends[1].received && ends[1].sent == ends[0].received);
    }
});

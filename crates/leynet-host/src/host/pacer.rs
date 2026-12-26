//! How much one relay connection may send, without I/O.

use std::collections::VecDeque;
use std::time::Duration;

use leynet_core::mesh::DATAGRAM;
use tokio::time::Instant;

/// What the switch charges for a message at least.
const LEAST: usize = 256;
/// The time over which the switch counts.
const PERIOD: Duration = Duration::from_secs(1);
/// Credit for timers that wake late. Idle time never earns more.
const BURST: Duration = Duration::from_millis(4);
/// How many pings to remember. An answer covers all before it.
const PINGS: usize = 64;

/// Keeps a relay connection within its budget. The switch ends a connection from
/// which it reads more than that within a second.
///
/// All traffic is paced together, including ACKs and repair. That alone is not
/// enough. When the network stands still for a moment, the switch then reads at
/// once what was sent meanwhile. So a WebSocket ping goes along now and then. The
/// connection keeps the order, and therefore the answer proves that the switch has
/// read everything before the ping. The rest can still be read together with
/// whatever comes next, and so can what was read within the last second. All of
/// that together stays within the budget.
pub(super) struct RelayPacer {
    due: Instant,
    rate: u32,
    /// The most that the switch may have to count in one second.
    most: u64,
    /// Bytes from one ping to the next.
    interval: u64,
    /// Bytes sent on this connection. The other counts are positions in these.
    sent: u64,
    /// The last ping, and those without an answer.
    asked: u64,
    pings: VecDeque<u64>,
    /// When it was proven that the switch had read everything up to here.
    read: VecDeque<(Instant, u64)>,
    /// It had read everything up to here a second ago. Zero until it has answered.
    past: u64,
}

impl RelayPacer {
    pub(super) fn new(budget: u32, now: Instant) -> Self {
        Self {
            due: now,
            // Headroom for jitter and the switch's fixed window.
            rate: (budget - budget / 8).max(256),
            // The answers to the switch's own pings do not wait for room.
            most: (budget - (budget / 64).max(1024)).into(),
            interval: (budget / 64).max(2048).into(),
            sent: 0,
            asked: 0,
            pings: VecDeque::new(),
            read: VecDeque::new(),
            past: 0,
        }
    }

    /// When the next packet may go. `None` while only an answer can make room.
    pub(super) fn next(&self) -> Option<Instant> {
        // The switch must have read everything up to here a second before.
        let needed = (self.sent + DATAGRAM as u64).saturating_sub(self.most);
        // One that never answers a ping leaves only the pace.
        let answers = self.past > 0 || !self.read.is_empty();
        if !answers || needed <= self.past {
            return Some(self.due);
        }
        let (at, _) = self.read.iter().find(|(_, sent)| *sent >= needed)?;
        Some(self.due.max(*at + PERIOD))
    }

    pub(super) async fn ready(&self) {
        match self.next() {
            Some(at) if at > Instant::now() => tokio::time::sleep_until(at).await,
            Some(_) => {}
            None => std::future::pending().await,
        }
    }

    /// Count a message that was sent.
    pub(super) fn charge(&mut self, now: Instant, bytes: usize) {
        while let Some((_, sent)) = self.read.pop_front_if(|(at, _)| *at + PERIOD <= now) {
            self.past = sent;
        }
        let bytes = u32::try_from(bytes.max(LEAST)).unwrap_or(u32::MAX);
        let earliest = now.checked_sub(BURST).unwrap_or(now);
        let time = Duration::from_secs_f64(f64::from(bytes) / f64::from(self.rate));
        self.due = self.due.max(earliest) + time;
        self.sent += u64::from(bytes);
    }

    /// The content of the ping to send now, if it is time for one. Counts it, too.
    pub(super) fn ping(&mut self, now: Instant) -> Option<[u8; 8]> {
        let due = self.asked == 0 || self.sent - self.asked >= self.interval;
        due.then(|| self.ask(now))
    }

    /// The content of a ping that goes out now in any case. Later ones are larger.
    pub(super) fn ask(&mut self, now: Instant) -> [u8; 8] {
        self.charge(now, 0);
        self.asked = self.sent;
        if self.pings.len() == PINGS {
            // Every second one is enough. The oldest stays, since its answer is next.
            let mut keep = false;
            self.pings.retain(|_| {
                keep = !keep;
                keep
            });
        }
        self.pings.push_back(self.sent);
        self.sent.to_be_bytes()
    }

    /// The switch has answered a ping. Any other content proves nothing.
    pub(super) fn pong(&mut self, now: Instant, content: &[u8]) {
        let Ok(content) = <[u8; 8]>::try_from(content) else {
            return;
        };
        let sent = u64::from_be_bytes(content);
        if let Some(index) = self.pings.iter().position(|ping| *ping == sent) {
            self.pings.drain(..=index);
            self.read.push_back((now, sent));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGETS: [u32; 3] = [16384, 256 * 1024, 4 * 1024 * 1024];

    struct Outcome {
        overloaded: bool,
        bytes: u64,
    }

    /// A device that always has something to send, and a switch this round trip away.
    /// During each stall, given as its start and length, nothing gets to the switch.
    /// All times are in milliseconds.
    fn run(budget: u32, trip: u64, stalls: &[(u64, u64)], answers: bool, length: u64) -> Outcome {
        let ms = Duration::from_millis;
        let start = Instant::now();
        let mut now = start;
        let mut pacer = RelayPacer::new(budget, start);
        let mut wire: VecDeque<(Instant, usize, Option<[u8; 8]>)> = VecDeque::new();
        let mut replies: VecDeque<(Instant, [u8; 8])> = VecDeque::new();
        let mut arrived = start;
        let (mut since, mut left) = (start, budget);
        let mut bytes = 0;
        let mut sizes = [65, 1400, 1400, 60, DATAGRAM].into_iter().cycle();
        while now < start + ms(length) {
            let send = pacer.next().map(|at| at.max(now));
            let arrival = wire.front().map(|(at, ..)| *at);
            let reply = replies.front().map(|(at, _)| *at);
            now = [send, arrival, reply].into_iter().flatten().min().unwrap();
            if reply == Some(now) {
                let (_, content) = replies.pop_front().unwrap();
                pacer.pong(now, &content);
            } else if arrival == Some(now) {
                // As in `meeting::switch::Leg::receive`.
                let (_, size, ping) = wire.pop_front().unwrap();
                if now - since >= PERIOD {
                    (since, left) = (now, budget);
                }
                let cost = size.max(256) as u32;
                let Some(rest) = left.checked_sub(cost) else {
                    let overloaded = true;
                    return Outcome { overloaded, bytes };
                };
                left = rest;
                bytes += u64::from(cost);
                if let Some(content) = ping.filter(|_| answers) {
                    replies.push_back((now + ms(trip) / 2, content));
                }
            } else {
                let mut transmit = |size, ping| {
                    let mut at = now + ms(trip) / 2;
                    for (from, length) in stalls {
                        let (from, to) = (start + ms(*from), start + ms(from + length));
                        if (from..to).contains(&at) {
                            at = to;
                        }
                    }
                    arrived = arrived.max(at);
                    wire.push_back((arrived, size, ping));
                };
                let size = sizes.next().unwrap();
                pacer.charge(now, size);
                transmit(size, None);
                if let Some(content) = pacer.ping(now) {
                    transmit(content.len(), Some(content));
                }
            }
        }
        let overloaded = false;
        Outcome { overloaded, bytes }
    }

    #[test]
    fn nothing_overloads_the_switch_whenever_the_network_stands_still() {
        let mut state = 1u32;
        let mut random = |below: u64| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            u64::from(state >> 8) % below
        };
        let (mut runs, mut paced) = (0, 0);
        for (budget, rounds) in BUDGETS.into_iter().zip([12, 8, 1]) {
            for trip in [0, 1, 20, 100, 300, 1500] {
                for _ in 0..rounds {
                    // The first one is often long, and others follow soon.
                    let mut stalls = vec![(1600, 50 + random(2500))];
                    while let Some((from, length)) = stalls.last()
                        && from + length < 5000
                    {
                        stalls.push((from + length + random(1500), 50 + random(700)));
                    }
                    let outcome = run(budget, trip, &stalls, true, 8000);
                    assert!(!outcome.overloaded, "{budget} {trip} {stalls:?}");
                    // It does not wait for ever, either.
                    let later = run(budget, trip, &stalls, true, 13_000);
                    let more = later.bytes - outcome.bytes;
                    assert!(
                        more > u64::from(budget),
                        "{budget} {trip} {stalls:?} {more}"
                    );
                    runs += 1;
                    paced += i32::from(run(budget, trip, &stalls, false, 8000).overloaded);
                }
            }
        }
        assert!(
            paced > runs / 2,
            "the pace alone fails in {paced} of {runs}"
        );
    }

    #[test]
    fn a_switch_nearby_costs_nothing_and_a_far_one_little() {
        // The smallest budget has only a few packets a second to spend on this.
        for (budget, least) in BUDGETS.into_iter().zip([0.7, 0.96, 0.97]) {
            for (trip, least) in [(0, least), (20, least), (100, least), (300, 0.7)] {
                let paced = run(budget, trip, &[], false, 10_000);
                let proven = run(budget, trip, &[], true, 10_000);
                assert!(!paced.overloaded && !proven.overloaded);
                let share = proven.bytes as f64 / paced.bytes as f64;
                assert!(share >= least, "{budget} {trip}: {share}");
                let used = paced.bytes as f64 / f64::from(budget) / 10.0;
                assert!((0.85..0.88).contains(&used), "{budget} {trip}: {used}");
            }
        }
    }

    #[test]
    fn idle_time_earns_no_burst() {
        for budget in BUDGETS {
            let mut pacer = RelayPacer::new(budget, Instant::now());
            let start = pacer.due + Duration::from_secs(30);
            for size in [65, 1400, 1400, 60, DATAGRAM].into_iter().cycle() {
                let now = pacer.next().unwrap().max(start);
                if now >= start + PERIOD {
                    break;
                }
                pacer.charge(now, size);
                pacer.ping(now);
            }
            let budget = u64::from(budget);
            assert!(pacer.sent <= budget && pacer.sent > budget / 4 * 3);
        }
    }

    #[test]
    fn only_the_answer_to_an_open_ping_makes_room() {
        let start = Instant::now();
        let mut pacer = RelayPacer::new(256 * 1024, start);
        pacer.charge(start, DATAGRAM);
        let first = pacer.ping(start).unwrap();
        assert_eq!(pacer.ping(start), None);
        pacer.pong(start, &first);

        // Now the switch answers, and the network stands still.
        let now = start + 5 * PERIOD;
        let mut pings = vec![];
        while pacer.next().is_some() {
            pacer.charge(now, DATAGRAM);
            pings.extend(pacer.ping(now));
            assert!(pacer.sent - pacer.past <= pacer.most);
        }
        assert!((40..PINGS).contains(&pings.len()), "{}", pings.len());
        let later = now + PERIOD;
        for wrong in [
            &[][..],
            &[0; 8],
            &[255; 8],
            &[7; 125],
            &first,
            &pings[9][..7],
        ] {
            pacer.pong(later, wrong);
            assert_eq!(pacer.next(), None);
        }
        // One covers all before it, and those count no more, not even once.
        pacer.pong(later, &pings[9]);
        assert_eq!(pacer.next(), Some(pacer.due.max(later + PERIOD)));
        for old in &pings[..=9] {
            pacer.pong(later + PERIOD, old);
        }
        assert_eq!((pacer.read.len(), pacer.pings.len()), (1, pings.len() - 10));
        pacer.charge(later + PERIOD, DATAGRAM);
        assert_eq!(pacer.past.to_be_bytes(), pings[9]);
    }

    #[test]
    fn a_switch_that_never_answers_leaves_the_pace() {
        let now = Instant::now();
        let mut pacer = RelayPacer::new(16384, now);
        for _ in 0..1000 {
            pacer.charge(now, DATAGRAM);
            pacer.ping(now);
            assert_eq!(pacer.next(), Some(pacer.due));
        }
        assert!((PINGS / 2..=PINGS).contains(&pacer.pings.len()));
        // The first answer still counts, however late it is.
        let first = pacer.pings[0];
        assert_eq!(first, 256 + DATAGRAM as u64);
        pacer.pong(now, &first.to_be_bytes());
        assert_eq!(pacer.next(), None);
    }
}

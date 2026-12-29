//! How much a sender should have under way, without I/O.

use std::time::Duration;

use super::named::MAX_MESSAGE;
use crate::Instant;

/// Room before the first measurement.
const START: usize = 256 * 1024;
/// Scheduling, batching, and timer wake floor across async hops so fast
/// sub-millisecond paths keep multiple full messages in flight without
/// collapsing into a two-message starvation trap.
const TIMER: Duration = Duration::from_millis(8);

/// A limit for unconfirmed bytes that follows the path. Only admit a message
/// while they are below it.
///
/// Congestion control answers loss, and a relay or a slow uplink loses nothing. It
/// lets a queue grow instead, in which every message waits behind the ones before
/// it. This limit keeps that queue short: it is about what the path has delivered
/// within two round trips.
#[derive(Clone, Debug)]
pub struct SendWindow {
    maximum: usize,
    ceiling: u32,
    limit: usize,
    minimum_rtt: Option<Duration>,
    bytes_per_second: u64,
    /// What arrived since the last measurement.
    delivered: u64,
    sampled: Instant,
}

impl SendWindow {
    /// The limit stays below `maximum`, and the measured rate below `ceiling`
    /// bytes per second.
    pub fn new(maximum: usize, ceiling: u32, now: Instant) -> Self {
        Self {
            maximum,
            ceiling,
            limit: START.min(maximum),
            minimum_rtt: None,
            bytes_per_second: 0,
            delivered: 0,
            sampled: now,
        }
    }

    /// Measure anew, on another path.
    pub fn restart(&mut self, now: Instant) {
        *self = Self::new(self.maximum, self.ceiling, now);
    }

    /// Anchor a fresh delivery sample when a peer transitions out of idle so
    /// idle time before a burst (or after an incomplete `< 20 ms` tail) is not
    /// divided into the next bandwidth sample.
    pub fn note_active(&mut self, now: Instant) {
        self.sampled = now;
        self.delivered = 0;
    }

    /// The peer has confirmed a message of so many bytes.
    pub fn delivered(&mut self, bytes: u64, rtt: Option<Duration>, now: Instant) {
        self.delivered = self.delivered.saturating_add(bytes);
        if let Some(rtt) = rtt {
            self.minimum_rtt = Some(self.minimum_rtt.map_or(rtt, |least| least.min(rtt)));
        }
        let rtt = rtt.unwrap_or(Duration::from_millis(50));
        let elapsed = now.saturating_duration_since(self.sampled);
        if elapsed >= rtt.max(Duration::from_millis(20)) {
            let rate = (self.delivered as f64 / elapsed.as_secs_f64()).min(f64::from(self.ceiling));
            let (rate, before) = (rate as u64, self.bytes_per_second);
            // Follow a faster path at once and a slower one gradually.
            self.bytes_per_second = if rate >= before {
                rate
            } else {
                (3 * before + rate) / 4
            };
            self.sampled = now;
            self.delivered = 0;
        }
        if self.bytes_per_second == 0 {
            self.limit = START.min(self.maximum);
            return;
        }
        // Two delay products, and room for one whole message. The time that a
        // message spent in a queue does not count, or the queue would keep itself,
        // and sub-millisecond paths still keep at least `TIMER` of pipeline depth.
        let trip = self
            .minimum_rtt
            .map_or(rtt, |least| rtt.min(2 * least.max(TIMER)))
            .max(TIMER);
        let products = 2.0 * self.bytes_per_second as f64 * trip.as_secs_f64();
        let target = MAX_MESSAGE
            .saturating_add(products as usize)
            .max(2 * MAX_MESSAGE)
            .min(self.maximum);
        self.limit = self.limit.saturating_add(bytes as usize).min(target);
    }

    /// How many bytes may be unconfirmed.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Put another limit in its place, until the next confirmation.
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit.min(self.maximum);
    }

    /// The measured rate, or zero before the first measurement.
    pub fn bytes_per_second(&self) -> u64 {
        self.bytes_per_second
    }

    /// The shortest round trip so far.
    pub fn minimum_rtt(&self) -> Option<Duration> {
        self.minimum_rtt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::named::WRITE_LIMIT;

    const MAXIMUM: usize = 2 * 1024 * 1024;

    /// Sends messages through a first-in, first-out link that loses nothing.
    /// Returns the longest time that one waited for its confirmation, and how
    /// much of the link was used.
    fn fill(rate: f64, base: Duration, messages: usize) -> (Duration, f64) {
        let start = Instant::now();
        let mut window = SendWindow::new(MAXIMUM, u32::MAX, start);
        // Seconds since the start.
        let (mut now, mut free) = (0.0f64, 0.0f64);
        let mut flying = std::collections::VecDeque::new();
        let mut longest = Duration::ZERO;
        let mut sent = 0;
        while sent < messages || !flying.is_empty() {
            while sent < messages && (flying.len() + 1) * MAX_MESSAGE <= window.limit() {
                free = free.max(now) + MAX_MESSAGE as f64 / rate;
                flying.push_back((now, free + base.as_secs_f64()));
                sent += 1;
            }
            let (since, done) = flying.pop_front().unwrap();
            now = done;
            let waited = Duration::from_secs_f64(now - since);
            longest = longest.max(waited);
            let at = start + Duration::from_secs_f64(now);
            window.delivered(MAX_MESSAGE as u64, Some(waited), at);
        }
        let ideal = (messages * MAX_MESSAGE) as f64 / rate;
        (longest, ideal / now)
    }

    #[test]
    fn a_slow_path_never_makes_a_message_wait_for_too_long() {
        // 16 KiB per second is less than what a phone gets at the edge of a cell.
        for (rate, base) in [(16 << 10, 400), (48 << 10, 100), (256 << 10, 50)] {
            let (longest, used) = fill(f64::from(rate), Duration::from_millis(base), 60);
            assert!(longest < WRITE_LIMIT * 3 / 4, "{rate}: {longest:?}");
            assert!(used > 0.9, "{rate}: used {used}");
        }
    }

    #[test]
    fn a_fast_path_is_used_well() {
        for (rate, base) in [(3 << 20, 5), (3 << 20, 80), (32 << 20, 20)] {
            let (longest, used) = fill(f64::from(rate), Duration::from_millis(base), 4000);
            assert!(longest < Duration::from_secs(1), "{rate}: {longest:?}");
            assert!(used > 0.8, "{rate}: used {used}");
        }
    }

    #[test]
    fn it_stays_within_its_bounds() {
        let start = Instant::now();
        let mut window = SendWindow::new(MAXIMUM, 1 << 20, start);
        assert_eq!(window.limit(), START);
        // A round trip of zero and a rate beyond all limits.
        for n in 1..1000u32 {
            let now = start + Duration::from_millis(20) * n;
            window.delivered(u64::MAX, Some(Duration::ZERO), now);
            assert!((2 * MAX_MESSAGE..=MAXIMUM).contains(&window.limit()));
        }
        assert_eq!(window.bytes_per_second(), 1 << 20);
        assert_eq!(window.minimum_rtt(), Some(Duration::ZERO));
        window.set_limit(usize::MAX);
        assert_eq!(window.limit(), MAXIMUM);
        window.restart(start);
        assert_eq!((window.limit(), window.bytes_per_second()), (START, 0));
        assert_eq!(window.minimum_rtt(), None);

        // A small device allows less than the start, and less than two messages.
        let mut small = SendWindow::new(MAX_MESSAGE, u32::MAX, start);
        assert_eq!(small.limit(), MAX_MESSAGE);
        small.delivered(1000, None, start + Duration::from_secs(1));
        assert_eq!(small.limit(), MAX_MESSAGE);
        // Time that goes backwards measures nothing.
        small.delivered(1000, None, start);
        assert_eq!(small.bytes_per_second(), 1000);
    }

    #[test]
    fn a_submillisecond_fast_path_keeps_pipeline_filled() {
        let start = Instant::now();
        let mut window = SendWindow::new(MAXIMUM, u32::MAX, start);
        // Simulate 10 seconds idle before first message enters.
        let burst = start + Duration::from_secs(10);
        window.note_active(burst);
        // Sub-millisecond LAN/loopback frame RTT (300 us) at 32 MiB/s.
        let mut now = burst;
        for _ in 0..40 {
            now += Duration::from_millis(2);
            window.delivered(MAX_MESSAGE as u64, Some(Duration::from_micros(300)), now);
        }
        assert!(
            window.limit() >= 4 * MAX_MESSAGE,
            "sub-ms fast path collapsed window to {} bytes (bw={} B/s)",
            window.limit(),
            window.bytes_per_second()
        );
        // Verify full simulation at 32 MiB/s with 300 us base latency stays saturated.
        let (longest, used) = fill(f64::from(32 << 20), Duration::from_micros(300), 2000);
        assert!(longest < Duration::from_millis(100), "{longest:?}");
        assert!(used > 0.9, "used {used}");
    }

    #[test]
    fn sub_20ms_tail_before_idle_does_not_collapse_bandwidth() {
        let start = Instant::now();
        let mut window = SendWindow::new(MAXIMUM, u32::MAX, start);
        // Scenario A: a small 1 KiB message finishes in 1 ms (leaving delivered > 0),
        // then the link sits idle for 10s, then a 64 KiB burst starts.
        window.note_active(start);
        window.delivered(
            1024,
            Some(Duration::from_millis(1)),
            start + Duration::from_millis(1),
        );
        let burst = start + Duration::from_secs(10);
        window.note_active(burst);
        let mut now = burst;
        for _ in 0..20 {
            now += Duration::from_millis(2);
            window.delivered(MAX_MESSAGE as u64, Some(Duration::from_millis(1)), now);
        }
        assert!(
            window.bytes_per_second() > (20 << 20),
            "bw collapsed after idle tail: {} B/s",
            window.bytes_per_second()
        );
        assert!(
            window.limit() >= 4 * MAX_MESSAGE,
            "window collapsed after idle tail: {} B",
            window.limit()
        );

        // Scenario B: warm 32 MiB/s link followed by 10x 1s-spaced 1 KiB pings
        // must not decay the warm bandwidth estimate during idle gaps.
        let warm_bw = window.bytes_per_second();
        for n in 1..=10u64 {
            let at = now + Duration::from_secs(n);
            window.note_active(at);
            window.delivered(
                1024,
                Some(Duration::from_millis(1)),
                at + Duration::from_millis(1),
            );
        }
        assert_eq!(window.bytes_per_second(), warm_bw);
    }
}

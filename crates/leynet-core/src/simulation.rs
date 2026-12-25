//! Seeded, bounded, virtual-time transport for protocol and application tests.
//! The scheduler never sleeps, opens sockets, or supplies protocol entropy.
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Clone, Copy, Default, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Link {
    pub delay: Duration,
    /// Uniform additional delay from zero through this many milliseconds.
    pub jitter_ms: u32,
    pub loss_per_mille: u16,
    pub duplicate_per_mille: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Stats {
    pub sent: u64,
    pub dropped: u64,
    pub duplicated: u64,
    pub delivered: u64,
    pub queue_drops: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery<T> {
    pub at: Duration,
    pub from: usize,
    pub to: usize,
    pub payload: T,
}

// Backlog in byte-nanoseconds avoids rounding drift for short packets.
// A transmitted datagram occupies the link before propagation delay.
struct Shaper<T> {
    rate: u64,
    capacity: u64,
    last: Duration,
    backlog: u128,
    length: fn(&T) -> usize,
}
impl<T> Shaper<T> {
    fn schedule(&mut self, clock: Duration, payload: &T) -> Result<Option<Duration>> {
        let rate = u128::from(self.rate);
        let elapsed = clock.saturating_sub(self.last).as_nanos();
        let waiting = self.backlog.saturating_sub(elapsed.saturating_mul(rate));
        let work = ((self.length)(payload) as u128) * 1_000_000_000;
        let total = waiting.saturating_add(work);
        if total > u128::from(self.capacity) * 1_000_000_000 {
            return Ok(None);
        }
        let nanos = u64::try_from(total.div_ceil(rate)).map_err(|_| Error::Capacity)?;
        let end = clock
            .checked_add(Duration::from_nanos(nanos))
            .ok_or(Error::Capacity)?;
        self.last = clock;
        self.backlog = total;
        Ok(Some(end))
    }
}

pub struct Network<T> {
    clock: Duration,
    sequence: u64,
    seed: u64,
    capacity: usize,
    nodes: usize,
    links: BTreeMap<(usize, usize), Link>,
    shapers: BTreeMap<(usize, usize), Shaper<T>>,
    queue: BTreeMap<(Duration, u64), Delivery<T>>,
    stats: Stats,
}

impl<T> Network<T> {
    pub fn new(nodes: usize, capacity: usize, seed: u64) -> Result<Self> {
        if nodes == 0 || capacity == 0 {
            return Err(Error::Configuration);
        }
        Ok(Self {
            clock: Duration::ZERO,
            sequence: 0,
            seed,
            capacity,
            nodes,
            links: BTreeMap::new(),
            shapers: BTreeMap::new(),
            queue: BTreeMap::new(),
            stats: Stats::default(),
        })
    }
    pub fn now(&self) -> Duration {
        self.clock
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    pub fn next_deadline(&self) -> Option<Duration> {
        self.queue.first_key_value().map(|(k, _)| k.0)
    }
    pub fn advance(&mut self, delta: Duration) -> Result<()> {
        self.clock = self.clock.checked_add(delta).ok_or(Error::Capacity)?;
        Ok(())
    }
    pub fn pop(&mut self) -> Option<Delivery<T>> {
        if self.next_deadline()? > self.clock {
            return None;
        }
        let (_, item) = self.queue.pop_first()?;
        self.stats.delivered += 1;
        Some(item)
    }
    pub fn link(&mut self, from: usize, to: usize, link: Link) -> Result<()> {
        if from >= self.nodes
            || to >= self.nodes
            || link.loss_per_mille > 1000
            || link.duplicate_per_mille > 1000
        {
            return Err(Error::Configuration);
        }
        self.links.insert((from, to), link);
        Ok(())
    }
    /// Configure independent one-way serialization and tail drop. Both
    /// arguments are byte counts. Reconfiguration resets the link's backlog.
    pub fn bandwidth(
        &mut self,
        from: usize,
        to: usize,
        bytes_per_second: u64,
        queue_bytes: u64,
    ) -> Result<()>
    where
        T: AsRef<[u8]>,
    {
        if from >= self.nodes || to >= self.nodes || bytes_per_second == 0 || queue_bytes == 0 {
            return Err(Error::Configuration);
        }
        self.shapers.insert(
            (from, to),
            Shaper {
                rate: bytes_per_second,
                capacity: queue_bytes,
                last: self.clock,
                backlog: 0,
                length: |item| item.as_ref().len(),
            },
        );
        Ok(())
    }

    /// Invalidate queued traffic for a crashed or rebound endpoint.
    pub fn disconnect(&mut self, id: usize) {
        let before = self.queue.len();
        self.queue.retain(|_, d| d.from != id && d.to != id);
        for (&(a, b), shaper) in &mut self.shapers {
            if a == id || b == id {
                shaper.backlog = 0;
            }
        }
        self.stats.dropped += (before - self.queue.len()) as u64;
    }
    /// Split two sets in both directions. Remove already queued cross-traffic.
    pub fn partition(&mut self, left: &[usize], right: &[usize]) -> Result<()> {
        if left.iter().chain(right).any(|id| *id >= self.nodes)
            || left.iter().any(|i| right.contains(i))
        {
            return Err(Error::Configuration);
        }
        let before = self.queue.len();
        self.queue.retain(|_, d| {
            !(left.contains(&d.from) && right.contains(&d.to)
                || right.contains(&d.from) && left.contains(&d.to))
        });
        self.stats.dropped += (before - self.queue.len()) as u64;
        for &a in left {
            for &b in right {
                let block = Link {
                    loss_per_mille: 1000,
                    ..Link::default()
                };
                self.link(a, b, block)?;
                self.link(b, a, block)?;
            }
        }
        Ok(())
    }
    pub fn reset_links(&mut self) {
        self.links.clear();
        self.shapers.clear();
    }
    // SplitMix64 used only for repeatable delivery decisions.
    fn sample(&mut self, range: u64) -> u64 {
        self.seed = self.seed.wrapping_add(0x9e3779b97f4a7c15);
        let mut x = self.seed;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
        (x ^ (x >> 31)) % range
    }

    pub fn send(&mut self, from: usize, to: usize, payload: T) -> Result<()>
    where
        T: Clone,
    {
        if from >= self.nodes || to >= self.nodes {
            return Err(Error::Configuration);
        }
        let link = self.links.get(&(from, to)).copied().unwrap_or_default();
        self.stats.sent += 1;
        if self.sample(1000) < u64::from(link.loss_per_mille) {
            self.stats.dropped += 1;
            return Ok(());
        }
        let twice = self.sample(1000) < u64::from(link.duplicate_per_mille);
        if self.capacity - self.queue.len() < 1 + usize::from(twice) || self.sequence > u64::MAX - 2
        {
            return Err(Error::Capacity);
        }
        let mut departure = self.clock;
        if let Some(link) = self.shapers.get_mut(&(from, to)) {
            let Some(at) = link.schedule(self.clock, &payload)? else {
                self.stats.dropped += 1;
                self.stats.queue_drops += 1;
                return Ok(());
            };
            departure = at;
        }
        let mut deadline = || {
            let jitter = Duration::from_millis(self.sample(u64::from(link.jitter_ms) + 1));
            departure
                .checked_add(link.delay)
                .and_then(|x| x.checked_add(jitter))
                .ok_or(Error::Capacity)
        };
        let at = deadline()?;
        if twice {
            let later = deadline()?;
            self.queue.insert(
                (later, self.sequence),
                Delivery {
                    at: later,
                    from,
                    to,
                    payload: payload.clone(),
                },
            );
            self.sequence += 1;
            self.stats.duplicated += 1;
        }
        self.queue.insert(
            (at, self.sequence),
            Delivery {
                at,
                from,
                to,
                payload,
            },
        );
        self.sequence += 1;
        Ok(())
    }
}

/// Reduce an ordered trace, retaining only a subsequence that still reproduces
/// the caller's failure. Recreate the initial state for every predicate call.
/// Returns `None` if the full trace does not reproduce. On success, no single
/// remaining event can be deleted while preserving the failure.
pub fn minimize<T: Clone>(trace: &[T], mut fails: impl FnMut(&[T]) -> bool) -> Option<Vec<T>> {
    if !fails(trace) {
        return None;
    }
    let mut best = trace.to_vec();
    let mut width = best.len();
    while width != 0 {
        let mut start = 0;
        while start < best.len() {
            let end = start.saturating_add(width).min(best.len());
            let candidate: Vec<_> = best[..start].iter().chain(&best[end..]).cloned().collect();
            if fails(&candidate) {
                best = candidate;
                start = 0;
            } else {
                start = end;
            }
        }
        width /= 2;
    }
    Some(best)
}

static LOOPBACK_PATHS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// From now on direct paths in this process may lead over the loopback network.
/// For tests with several nodes on one computer, whose firewall could hold back
/// packets between them. An application must never call this.
pub fn allow_loopback_paths() {
    LOOPBACK_PATHS.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn loopback_paths() -> bool {
    LOOPBACK_PATHS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn trace(seed: u64) -> Result<(Vec<Delivery<u32>>, Stats)> {
        let mut net = Network::new(3, 256, seed)?;
        net.link(
            0,
            1,
            Link {
                delay: Duration::from_millis(5),
                jitter_ms: 90,
                loss_per_mille: 200,
                duplicate_per_mille: 500,
            },
        )?;
        for n in 0..100 {
            net.send(0, 1, n)?;
        }
        assert!(net.pop().is_none());
        let mut events = vec![];
        while let Some(at) = net.next_deadline() {
            net.advance(at - net.now())?;
            events.push(net.pop().unwrap());
        }
        Ok((events, net.stats()))
    }

    #[test]
    fn bandwidth_serializes_per_direction_and_drops_only_excess_bytes() -> Result<()> {
        let mut net = Network::new(2, 32, 9)?;
        net.bandwidth(0, 1, 1000, 1500)?;
        net.send(0, 1, vec![1; 1000])?;
        net.send(0, 1, vec![2; 500])?;
        net.send(0, 1, vec![3; 1])?;
        net.send(1, 0, vec![4; 1000])?;
        assert_eq!(net.pop().unwrap().payload[0], 4);
        assert_eq!(net.stats().queue_drops, 1);
        net.advance(Duration::from_millis(250))?;
        net.send(0, 1, vec![5; 250])?;
        assert!(net.pop().is_none());
        for (delay, value) in [(750, 1), (500, 2), (250, 5)] {
            net.advance(Duration::from_millis(delay))?;
            let packet = net.pop().unwrap();
            assert_eq!(packet.at, net.now());
            assert_eq!(packet.payload[0], value);
        }
        Ok(())
    }

    #[test]
    fn replay_is_stable_bounded_and_ordered() -> Result<()> {
        let (events, stats) = trace(27)?;
        // Reduce a real out-of-order delivery to its two causal packets.
        let reduced = minimize(&events, |xs| {
            xs.windows(2).any(|w| w[0].payload > w[1].payload)
        })
        .unwrap();
        assert_eq!(reduced.len(), 2);
        assert!(reduced[0].at <= reduced[1].at && reduced[0].payload > reduced[1].payload);
        assert!(minimize(&events, |_| false).is_none());
        assert!(minimize(&events, |_| true).unwrap().is_empty());
        let replay = trace(27)?;
        assert_eq!(events, replay.0);
        assert_eq!(stats, replay.1);
        assert_ne!(events, trace(28)?.0);
        assert!(stats.duplicated > 0 && stats.dropped > 0);
        assert!(events.windows(2).all(|w| w[0].at <= w[1].at));
        assert!(events.windows(2).any(|w| w[0].payload > w[1].payload));
        let mut n = Network::new(3, 1, 0)?;
        n.send(1, 0, 1)?;
        assert!(n.send(0, 1, 2).is_err());
        n.disconnect(1);
        assert!(n.pop().is_none());
        n.partition(&[0], &[1, 2])?;
        n.send(2, 0, 3)?;
        assert!(n.pop().is_none());
        n.reset_links();
        n.send(2, 0, 4)?;
        assert_eq!(n.pop().unwrap().payload, 4);
        Ok(())
    }
}

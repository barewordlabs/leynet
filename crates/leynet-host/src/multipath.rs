//! Selection across independent links sharing logical peer addresses.
use crate::waiting::Mutex;
use crate::{
    DatagramCarrier, Error, Result,
    identity::Id,
    mesh::{Datagram, packet_destination},
};
use std::collections::BTreeMap;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub struct PathQuality {
    /// Largest encrypted datagram accepted by this link, including encapsulation overhead charged by LeyNet.
    pub mtu: usize,
    pub rtt: Duration,
    pub loss_per_mille: u16,
    pub metered: bool,
}
impl Default for PathQuality {
    fn default() -> Self {
        Self {
            mtu: 65535,
            rtt: Duration::from_millis(50),
            loss_per_mille: 0,
            metered: false,
        }
    }
}
/// Lower scores win. Return None to prohibit a path. Must not block or re-enter the host.
pub trait PathPolicy: Send + Sync {
    /// Number of recent destinations to measure. May change under memory pressure.
    /// Applied at the next send, bounded to 16..=4096.
    fn low_power(&self) -> bool {
        false
    }
    fn history_capacity(&self) -> usize {
        256
    }
    fn score(&self, index: usize, destination: SocketAddr, path: PathQuality) -> Option<u64>;
    /// Optional data-specific cost, for example energy budget for bulk traffic.
    /// Only called on paths admitted by score.
    fn traffic_cost(&self, _index: usize, _priority: crate::Priority, score: u64) -> u64 {
        score
    }
}
/// Live managed-route policy. Bits 0, 1 and 2 select primary, application
/// carrier and direct respectively. Costs are additive microseconds. A
/// policy can further restrict, but never override, a builder prohibition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct PathPreferences {
    pub allowed: u8,
    pub metered: u8,
    pub low_power: bool,
    pub history: usize,
    pub costs: [u32; 3],
}
impl Default for PathPreferences {
    fn default() -> Self {
        Self {
            allowed: 7,
            metered: 0,
            low_power: false,
            history: 256,
            costs: [0; 3],
        }
    }
}
impl PathPreferences {
    pub(crate) fn validate(self) -> Result<()> {
        if !(1..=7).contains(&self.allowed)
            || self.metered > 7
            || !(16..=4096).contains(&self.history)
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    pub(crate) fn compose(self, base: Arc<dyn PathPolicy>) -> Result<Arc<dyn PathPolicy>> {
        self.validate()?;
        Ok(Arc::new(ManagedPolicy(self, base)))
    }
}
struct ManagedPolicy(PathPreferences, Arc<dyn PathPolicy>);
impl PathPolicy for ManagedPolicy {
    fn low_power(&self) -> bool {
        self.0.low_power || self.1.low_power()
    }
    fn history_capacity(&self) -> usize {
        self.0
            .history
            .min(self.1.history_capacity().clamp(16, 4096))
    }
    fn score(&self, i: usize, to: SocketAddr, mut q: PathQuality) -> Option<u64> {
        let cost = *self.0.costs.get(i)?;
        if self.0.allowed & (1 << i) == 0 {
            return None;
        }
        q.metered |= self.0.metered & (1 << i) != 0;
        self.1
            .score(i, to, q)
            .map(|v| v.saturating_add(cost.into()))
    }
    fn traffic_cost(&self, i: usize, p: crate::Priority, score: u64) -> u64 {
        let penalty = if i < 3 && self.0.metered & (1 << i) != 0 && p == crate::Priority::Background
        {
            250_000
        } else {
            0
        };
        self.1.traffic_cost(i, p, score).saturating_add(penalty)
    }
}
pub struct PreferResponsive;
impl PathPolicy for PreferResponsive {
    fn score(&self, _: usize, _: SocketAddr, q: PathQuality) -> Option<u64> {
        Some(
            (q.rtt.as_micros().min(u128::from(u32::MAX)) as u64)
                + u64::from(q.loss_per_mille) * 500
                + u64::from(q.metered) * 100_000,
        )
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct PathStats {
    pub accepted: u64,
    pub refused: u64,
    pub quality: PathQuality,
    retry: Option<Instant>,
    streak: u8,
}
/// Passive carrier counters are separate from authenticated path evidence.
#[derive(Clone, Copy, Default, Debug)]
pub struct Measurement {
    pub samples: u64,
    pub missed: u64,
    pub rtt: Duration,
    pub loss_per_mille: u16,
    pub verified_size: usize,
    pub ceiling: Option<usize>,
}
#[derive(Clone, Copy, Default)]
pub(crate) struct Monitor {
    pub(crate) data: Measurement,
    pending: Option<([u8; 16], Instant, usize)>,
    last: Option<Instant>,
    failures: u8,
}
impl Monitor {
    pub(crate) fn quality(&self, mut base: PathQuality) -> PathQuality {
        if self.data.samples > 0 {
            base.rtt = self.data.rtt;
        }
        base.loss_per_mille = base.loss_per_mille.max(self.data.loss_per_mille);
        if let Some(max) = self.data.ceiling {
            base.mtu = base.mtu.min(max);
        }
        base
    }
    pub(crate) fn issue(&mut self, now: Instant, mtu: usize) -> Option<([u8; 16], usize)> {
        if let Some((_, sent, size)) = self.pending {
            if now.saturating_duration_since(sent) < Duration::from_secs(2) {
                return None;
            }
            self.pending = None;
            self.data.missed = self.data.missed.saturating_add(1);
            self.data.loss_per_mille = (3 * self.data.loss_per_mille + 1000) / 4;
            if size > 96 && self.data.verified_size >= 96 {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= 2 {
                    // A formerly working MTU can shrink. Step down and
                    // revalidate the smaller size before probing up again.
                    if size <= self.data.verified_size {
                        self.data.verified_size = 96;
                        self.data.ceiling = Some(96);
                    } else {
                        self.data.ceiling = Some(self.data.verified_size);
                    }
                    self.failures = 0;
                }
            }
        }
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
            || mtu < 96
        {
            return None;
        }
        let n = self.data.samples.saturating_add(self.data.missed);
        let sizes = [96, 1280, 1344, 1500, 1690];
        let size = if n.is_multiple_of(4) {
            96
        } else {
            sizes
                .into_iter()
                .find(|v| *v > self.data.verified_size)
                .unwrap_or(1690)
                .min(mtu)
        };
        let token = crate::random().ok()?;
        self.pending = Some((token, now, size));
        self.last = Some(now);
        Some((token, size))
    }
    pub(crate) fn complete(&mut self, token: [u8; 16], now: Instant) {
        let Some((expected, sent, size)) = self.pending else {
            return;
        };
        if token != expected || now < sent || now.duration_since(sent) >= Duration::from_secs(2) {
            return;
        }
        self.pending = None;
        let elapsed = now.duration_since(sent);
        self.data.rtt = if self.data.samples == 0 {
            elapsed
        } else {
            (self.data.rtt * 3 + elapsed) / 4
        };
        self.data.samples = self.data.samples.saturating_add(1);
        self.data.loss_per_mille = self.data.loss_per_mille * 3 / 4;
        if size >= self.data.verified_size {
            // Only losses in a row mean that the path got smaller.
            self.failures = 0;
        }
        if size > self.data.verified_size {
            self.data.verified_size = size;
            if self.data.ceiling.is_some() {
                self.data.ceiling = (size < 1690).then_some(size);
            }
        }
    }
}
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct PathUsage {
    pub tracked: usize,
    pub limit: usize,
    pub evictions: u64,
}

// Active sends determine recency. Background probes and late replies must
// neither pin abandoned entries nor resurrect a displaced destination.
pub(crate) struct PathTable<T> {
    values: BTreeMap<Id, (u64, T)>,
    oldest: BTreeMap<u64, Id>,
    serial: u64,
    evictions: u64,
}
impl<T> Default for PathTable<T> {
    fn default() -> Self {
        Self {
            values: BTreeMap::new(),
            oldest: BTreeMap::new(),
            serial: 0,
            evictions: 0,
        }
    }
}
impl<T> PathTable<T> {
    pub(crate) fn usage(&self, limit: usize) -> PathUsage {
        PathUsage {
            tracked: self.values.len(),
            limit: limit.clamp(16, 4096),
            evictions: self.evictions,
        }
    }
    pub(crate) fn get(&self, id: &Id) -> Option<&T> {
        self.values.get(id).map(|v| &v.1)
    }
    pub(crate) fn get_mut(&mut self, id: &Id) -> Option<&mut T> {
        self.values.get_mut(id).map(|v| &mut v.1)
    }
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (&Id, &mut T)> {
        self.values.iter_mut().map(|(id, (_, v))| (id, v))
    }
    pub(crate) fn remove(&mut self, id: &Id) {
        if let Some((age, _)) = self.values.remove(id) {
            self.oldest.remove(&age);
        }
    }
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&Id, &T) -> bool) {
        self.values.retain(|id, (age, v)| {
            if keep(id, v) {
                true
            } else {
                self.oldest.remove(age);
                false
            }
        });
    }
    pub(crate) fn touch(&mut self, id: Id, limit: usize, init: impl FnOnce() -> T) -> &mut T {
        if self.serial == u64::MAX {
            let previous = std::mem::take(&mut self.oldest);
            self.serial = 0;
            for id in previous.into_values() {
                self.serial += 1;
                if let Some((age, _)) = self.values.get_mut(&id) {
                    *age = self.serial;
                    self.oldest.insert(*age, id);
                }
            }
        }
        if let Some((age, _)) = self.values.get(&id) {
            self.oldest.remove(age);
        }
        while self.oldest.len() >= limit.clamp(16, 4096) {
            if let Some((_, victim)) = self.oldest.pop_first() {
                self.values.remove(&victim);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        self.serial += 1;
        self.oldest.insert(self.serial, id);
        let entry = self.values.entry(id).or_insert_with(|| (0, init()));
        entry.0 = self.serial;
        &mut entry.1
    }
}

struct Destination {
    cursor: usize,
    to: SocketAddr,
    last: Instant,
    sampled: Option<Instant>,
    paths: [Monitor; 8],
}
/// Up to eight full-duplex carriers. Feed incoming packets from all of them to
/// LeyNet::drive with their stable logical source address.
pub struct Multipath {
    links: Vec<Arc<dyn DatagramCarrier>>,
    poll: std::sync::atomic::AtomicUsize,
    state: Mutex<[PathStats; 8]>,
    destinations: Mutex<PathTable<Destination>>,
    policy: Arc<dyn PathPolicy>,
}
impl Multipath {
    pub fn new(links: Vec<Arc<dyn DatagramCarrier>>) -> Result<Self> {
        if !(1..=8).contains(&links.len()) {
            return Err(Error::Configuration);
        }
        Ok(Self {
            links,
            poll: Default::default(),
            state: Mutex::new([PathStats::default(); 8]),
            destinations: Mutex::default(),
            policy: Arc::new(PreferResponsive),
        })
    }
    pub fn policy(mut self, policy: impl PathPolicy + 'static) -> Self {
        self.policy = Arc::new(policy);
        self
    }
    pub fn update(&self, index: usize, quality: PathQuality) -> Result<()> {
        if index >= self.links.len() || quality.loss_per_mille > 1000 || quality.mtu > 65535 {
            return Err(Error::Configuration);
        }
        let mut state = self.state.lock().map_err(|_| Error::State)?;
        state[index].quality = quality;
        state[index].retry = None;
        state[index].streak = 0;
        drop(state);
        let mut destinations = self.destinations.lock().map_err(|_| Error::State)?;
        for (_, d) in destinations.iter_mut() {
            d.paths[index] = Monitor::default();
            d.sampled = None;
        }
        Ok(())
    }
    pub fn path_usage(&self) -> Result<PathUsage> {
        Ok(self
            .destinations
            .lock()
            .map_err(|_| Error::State)?
            .usage(self.policy.history_capacity()))
    }
    pub fn measurements(&self, id: Id) -> Result<Vec<Measurement>> {
        let destinations = self.destinations.lock().map_err(|_| Error::State)?;
        let d = destinations.get(&id).ok_or(Error::NoRoute)?;
        Ok(d.paths[..self.links.len()].iter().map(|m| m.data).collect())
    }
    pub fn stats(&self) -> Result<Vec<PathStats>> {
        Ok(self.state.lock().map_err(|_| Error::State)?[..self.links.len()].to_vec())
    }
}
impl DatagramCarrier for Multipath {
    fn try_receive(&self) -> Option<Vec<u8>> {
        let first = self.poll.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (0..self.links.len())
            .find_map(|n| self.links[first.wrapping_add(n) % self.links.len()].try_receive())
    }
    fn sample_paths(
        &self,
        now: Instant,
        make: &mut dyn FnMut(Id, [u8; 16], usize) -> Result<Datagram>,
    ) {
        let Ok(stats) = self.stats() else { return };
        let mut work = vec![];
        let low = self.policy.low_power();
        let budget = if low { 4 } else { 32 };
        if let Ok(mut destinations) = self.destinations.lock() {
            destinations
                .retain(|_, d| now.saturating_duration_since(d.last) < Duration::from_secs(60));
            let mut due: Vec<_> = destinations.iter_mut().collect();
            due.sort_by_key(|(_, d)| d.sampled);
            for (&id, d) in due {
                if work.len() >= budget {
                    break;
                }
                if low
                    && d.sampled
                        .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(8))
                {
                    continue;
                }
                let start = d.cursor;
                for offset in 0..stats.len() {
                    let i = (start + offset) % stats.len();
                    let path = &stats[i];
                    if work.len() >= budget {
                        break;
                    }
                    if path.quality.loss_per_mille < 1000
                        && let Some((token, size)) = d.paths[i].issue(now, path.quality.mtu)
                    {
                        d.cursor = (i + 1) % stats.len();
                        d.sampled = Some(now);
                        work.push((id, d.to, i, token, size));
                    }
                }
            }
        }
        for (id, to, i, token, size) in work {
            if self.policy.score(i, to, stats[i].quality).is_some()
                && let Ok(Datagram(address, bytes)) = make(id, token, size)
                && address == to
                && bytes.len() == size
            {
                let _ = self.links[i].try_send(to, bytes);
            } else if let Ok(mut destinations) = self.destinations.lock()
                && let Some(d) = destinations.get_mut(&id)
            {
                d.paths[i].pending = None;
            }
        }
    }
    fn path_sample(&self, peer: Id, token: [u8; 16], now: Instant) {
        if let Ok(mut destinations) = self.destinations.lock()
            && let Some(d) = destinations.get_mut(&peer)
        {
            for m in &mut d.paths {
                m.complete(token, now);
            }
        }
    }
    fn try_send(&self, to: SocketAddr, packet: Vec<u8>) -> Result<()> {
        let mut state = *self.state.lock().map_err(|_| Error::State)?;
        let now = tokio::time::Instant::now().into_std();
        if let Ok(id) = packet_destination(&packet) {
            let mut destinations = self.destinations.lock().map_err(|_| Error::State)?;
            {
                let d = destinations.touch(id, self.policy.history_capacity(), || Destination {
                    cursor: 0,
                    to,
                    last: now,
                    sampled: None,
                    paths: [Monitor::default(); 8],
                });
                if d.to != to {
                    d.paths = [Monitor::default(); 8];
                    d.to = to;
                    d.cursor = 0;
                    d.sampled = None;
                }
                d.last = now;
                for (path, monitor) in state.iter_mut().zip(d.paths) {
                    path.quality = monitor.quality(path.quality);
                }
            }
        }
        let mut order = [(false, 0, 0); 8];
        let mut count = 0;
        for (i, path) in state.iter().enumerate().take(self.links.len()) {
            if path.quality.mtu >= packet.len()
                && path.quality.loss_per_mille < 1000
                && let Some(score) = self.policy.score(i, to, path.quality)
            {
                order[count] = (path.retry.is_some_and(|at| at > now), score, i);
                count += 1;
            }
        }
        order[..count].sort_unstable();
        let mut packet = Some(packet);
        let mut last = Error::NoRoute;
        for (n, &(_, _, i)) in order[..count].iter().enumerate() {
            let bytes = if n + 1 == count {
                packet.take()
            } else {
                packet.clone()
            }
            .ok_or(Error::State)?;
            let result = self.links[i].try_send(to, bytes);
            let mut state = self.state.lock().map_err(|_| Error::State)?;
            let path = &mut state[i];
            match result {
                Ok(()) => {
                    path.accepted = path.accepted.saturating_add(1);
                    path.retry = None;
                    path.streak = 0;
                    return Ok(());
                }
                Err(e @ (Error::Capacity | Error::Unavailable | Error::NoRoute)) => {
                    path.refused = path.refused.saturating_add(1);
                    path.retry = Some(now + Duration::from_millis(250 << path.streak.min(5)));
                    path.streak = path.streak.saturating_add(1);
                    last = e;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_samples_expire_and_relearn_a_shrunken_path() {
        let mut m = Monitor::default();
        let mut now = Instant::now();
        for size in [96, 1280, 1344, 1500, 96, 1690] {
            let (token, probe) = m.issue(now, 1690).unwrap();
            assert_eq!(probe, size);
            let mut wrong = token;
            wrong[0] ^= 1;
            m.complete(wrong, now);
            assert!(m.pending.is_some());
            m.complete(token, now + Duration::from_millis(10));
            m.complete(token, now + Duration::from_millis(30));
            now += Duration::from_secs(1);
        }
        assert_eq!(m.data.samples, 6);
        assert_eq!(m.data.rtt, Duration::from_millis(10));
        for _ in 0..2 {
            let (token, size) = m.issue(now, 1690).unwrap();
            assert_eq!(size, 1690);
            now += Duration::from_secs(2);
            m.complete(token, now);
        }
        for expected in [96, 1280] {
            let (token, size) = m.issue(now, 1690).unwrap();
            assert_eq!(size, expected);
            m.complete(token, now);
            now += Duration::from_secs(1);
        }
        assert_eq!(m.data.missed, 2);
        assert!(m.data.loss_per_mille > 0);
        assert_eq!(m.quality(PathQuality::default()).mtu, 1280);
    }
    #[test]
    fn a_rare_loss_does_not_shrink_a_working_path() {
        let mut m = Monitor::default();
        let mut now = Instant::now();
        // One probe in twenty is lost, never two in a row.
        for n in 0..400 {
            let (token, _) = m.issue(now, 1690).unwrap();
            if n > 20 && n % 20 == 1 {
                now += Duration::from_secs(2);
                continue;
            }
            m.complete(token, now + Duration::from_millis(10));
            now += Duration::from_secs(1);
            if n > 20 {
                assert_eq!(m.quality(PathQuality::default()).mtu, 65535, "{n}");
            }
        }
        assert!(m.data.missed > 10);
    }
    #[test]
    fn respects_mtu_and_never_duplicates_uncertain_packets() -> Result<()> {
        struct Ambiguous;
        impl DatagramCarrier for Ambiguous {
            fn try_send(&self, _: SocketAddr, _: Vec<u8>) -> Result<()> {
                Err(Error::DeliveryUncertain)
            }
        }
        struct Accept;
        impl DatagramCarrier for Accept {
            fn try_send(&self, _: SocketAddr, _: Vec<u8>) -> Result<()> {
                Ok(())
            }
        }
        let to = SocketAddr::from(([127, 0, 0, 1], 8090));
        let paths = Multipath::new(vec![Arc::new(Ambiguous), Arc::new(Accept)])?;
        assert!(matches!(
            paths.try_send(to, vec![0; 900]),
            Err(Error::DeliveryUncertain)
        ));
        assert_eq!(paths.stats()?[1].accepted, 0);
        paths.update(
            0,
            PathQuality {
                mtu: 800,
                ..PathQuality::default()
            },
        )?;
        paths.try_send(to, vec![0; 900])?;
        assert_eq!(paths.stats()?[1].accepted, 1);
        paths.update(
            1,
            PathQuality {
                loss_per_mille: 1000,
                ..PathQuality::default()
            },
        )?;
        assert!(matches!(
            paths.try_send(to, vec![0; 900]),
            Err(Error::NoRoute)
        ));
        Ok(())
    }
}

#[test]
fn lifecycle_destinations_adapt_to_pressure_and_keep_hot_routes() {
    let mut paths = PathTable::default();
    let id = |n: u64| Id::from_bytes(n.to_be_bytes());
    for n in 0..1024 {
        paths.touch(id(n), 256, || n);
        assert_eq!(*paths.touch(id(0), 256, || u64::MAX), 0);
    }
    assert!(paths.get(&id(1)).is_none());
    assert_eq!(paths.get(&id(1023)), Some(&1023));
    assert_eq!(paths.usage(256).evictions, 768);
    paths.serial = u64::MAX;
    paths.touch(id(0), 16, || 0);
    assert_eq!(paths.usage(16).tracked, 16);
    assert_eq!(paths.get(&id(1023)), Some(&1023));
    paths.retain(|_, v| *v == 0);
    assert_eq!(paths.oldest.len(), 1);
    paths.remove(&id(0));
    assert!(paths.oldest.is_empty());
}

#[test]
fn continuity_managed_preferences_respect_builder_and_traffic_class() -> Result<()> {
    let prefs = PathPreferences {
        allowed: 5,
        metered: 4,
        history: 32,
        low_power: true,
        costs: [50, 0, 500],
    };
    let policy = prefs.compose(Arc::new(PreferResponsive))?;
    let addr = SocketAddr::from(([127, 0, 0, 1], 1));
    assert_eq!(policy.history_capacity(), 32);
    assert!(policy.low_power());
    assert_eq!(policy.score(1, addr, Default::default()), None);
    assert_eq!(policy.score(2, addr, Default::default()), Some(150500));
    assert_eq!(
        policy.traffic_cost(2, crate::Priority::Background, 1),
        250001
    );
    assert_eq!(policy.traffic_cost(2, crate::Priority::Interactive, 1), 1);
    let derived = PathPreferences::default().compose(policy)?;
    assert_eq!(derived.score(1, addr, Default::default()), None);
    assert!(
        PathPreferences {
            allowed: 0,
            ..prefs
        }
        .compose(derived)
        .is_err()
    );
    Ok(())
}

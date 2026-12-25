//! Connection-wide write admission. Never block a channel's receive/ACK loop on another writer.
use super::*;
use crate::ChannelState;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{
        Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::{
    sync::{Notify, broadcast},
    time::Instant,
};

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum Priority {
    Background,
    #[default]
    Normal,
    Interactive,
}

/// Snapshot supplied to a scheduler on delivery or loss. Every channel already
/// answers loss with its own congestion window.
#[derive(Clone, Copy, Debug)]
pub struct FlowSample {
    pub peer: Id,
    pub lost: bool,
    pub rtt: Option<Duration>,
    pub minimum_rtt: Option<Duration>,
    pub delivered_bytes_per_second: u64,
}
#[derive(Clone, Copy, Debug)]
pub struct FlowLimits {
    pub window_bytes: usize,
    pub bytes_per_second: u32,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Observation {
    pub sequence: u64,
    pub channel: Option<u64>,
    pub elapsed_ms: u64,
    pub cause: &'static str,
    pub guidance: &'static str,
}
#[derive(Debug, Serialize)]
pub struct Diagnostics {
    pub channels_in_use: usize,
    pub channel_limit: usize,
    pub suspended: bool,
    pub observations: Vec<Observation>,
    pub problems: Vec<Problem>,
}
#[derive(Default)]
struct History {
    sequence: u64,
    observations: std::collections::VecDeque<Observation>,
    problems: std::collections::VecDeque<Problem>,
}

/// Per-peer policy. Weights are clamped to 1..=16. A waiting write ages into
/// the highest class so an always-busy interactive topic cannot starve bulk work.
pub trait Scheduler: Send + Sync {
    /// Synchronous, bounded and non-reentrant. Results are capped at the
    /// deployment and per-peer limits and must fit one complete message.
    fn adjust(&self, _signal: FlowSample, recommended: FlowLimits) -> FlowLimits {
        recommended
    }
    fn weight(&self, priority: Priority) -> u8 {
        match priority {
            Priority::Interactive => 8,
            Priority::Normal => 4,
            Priority::Background => 1,
        }
    }
    /// A ceiling for one peer. The deployment profile applies in any case.
    fn bytes_per_second(&self, _peer: Id) -> u32 {
        u32::MAX
    }
}
struct DefaultScheduler;
impl Scheduler for DefaultScheduler {}

pub trait IdentityProvider: Send + Sync {
    fn load(&self, namespace: &str) -> Result<Identity>;
}
pub trait Policy: Send + Sync {
    /// Called on the blocking host worker before persistence. Do not re-enter this network.
    fn approve(&self, _public_key: &[u8; 32], _access: Access) -> bool {
        true
    }
    fn approve_replacement(&self, _old: Id, _public_key: &[u8; 32], _access: Access) -> bool {
        true
    }
    fn allow_channel(&self, _peer: Id, _name: &str, _kind: ChannelKind) -> bool {
        true
    }
}
struct DefaultPolicy;
impl Policy for DefaultPolicy {}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[repr(u8)]
pub enum ChannelKind {
    Messages = 0,
    Service = 1,
    Stream = 2,
    File = 3,
    Datagram = 4,
    Sequenced = 5,
    Latest = 6,
    Rpc = 7,
}
impl ChannelKind {
    pub(crate) fn unreliable(self) -> bool {
        matches!(self, Self::Datagram | Self::Sequenced | Self::Latest)
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum NetworkEvent {
    EnrollmentPending {
        peer: String,
    },
    Paired {
        peer: String,
    },
    MemberUpdated {
        peer: String,
    },
    Forgotten {
        peer: String,
    },
    Suspended,
    Resumed,
    Shutdown,
    Channel {
        peer: String,
        kind: ChannelKind,
        route: String,
        state: ChannelState,
    },
}

/// Admission limits apply before allocating a channel pump, including passive opens.
#[derive(Clone, Copy, Default, Debug, Serialize)]
pub enum DeploymentProfile {
    Constrained,
    Mobile,
    #[default]
    Desktop,
    Server,
}
#[derive(Clone, Copy, Debug, Serialize)]
pub struct ResourceBudget {
    pub channels: usize,
    pub channels_per_peer: usize,
    pub messages_per_queue: usize,
    /// Receive window of each channel in frames of up to 1,200 bytes.
    pub channel_window: u16,
    pub bytes_per_peer: usize,
    /// Ceiling for one peer. Each channel follows the path below it.
    pub bytes_per_second: u32,
    /// The rate that background, battery and heat limits are a part of.
    pub sustained_bytes_per_second: u32,
    pub calls_per_service: usize,
}
impl DeploymentProfile {
    pub fn budget(self) -> ResourceBudget {
        let (channels, channels_per_peer, messages_per_queue, window, kib, calls_per_service) =
            match self {
                Self::Constrained => (8, 4, 2, 64, 64, 2),
                Self::Mobile => (32, 8, 8, 256, 512, 8),
                Self::Desktop => (128, 32, 16, 1024, 2048, 32),
                Self::Server => (128, 32, 16, 1024, 4096, 32),
            };
        // The path sets the pace. The ceiling only bounds a wrong estimate.
        let (ceiling, sustained) = match self {
            Self::Constrained => (1, 1),
            Self::Mobile => (128, 8),
            Self::Desktop => (1024, 64),
            Self::Server => (1024, 128),
        };
        ResourceBudget {
            channels,
            channels_per_peer,
            messages_per_queue,
            channel_window: window,
            bytes_per_peer: kib * 1024,
            bytes_per_second: ceiling * 1024 * 1024,
            sustained_bytes_per_second: sustained * 1024 * 1024,
            calls_per_service,
        }
    }
}
pub(crate) struct Runtime {
    pub(crate) budget: ResourceBudget,
    pub(crate) channels: Arc<tokio::sync::Semaphore>,
    pub(crate) next_channel: AtomicU64,
    started: Instant,
    history: Mutex<History>,
    simulated_epoch: Option<Instant>,
    pub(crate) events: broadcast::Sender<NetworkEvent>,
    pub(crate) epoch: AtomicU64,
    pub(crate) suspended: AtomicBool,
    pub(crate) policy: Arc<dyn Policy>,
    scheduler: Arc<dyn Scheduler>,
    flows: Mutex<BTreeMap<Id, Weak<Flow>>>,
    limits: Mutex<BTreeMap<Id, PeerLimits>>,
    pub(crate) changes: tokio::sync::watch::Sender<()>,
    // Separate from channel events, so a recovery pass cannot wake itself.
    // True is terminal, including for observers created after shutdown.
    pub(super) recovery_changed: tokio::sync::watch::Sender<bool>,
    pub(crate) capacity_changed: tokio::sync::watch::Sender<()>,
    rate_cap: std::sync::atomic::AtomicU32,
    tuning: Arc<std::sync::atomic::AtomicU32>,
}
impl Runtime {
    pub(super) fn new(
        policy: Option<Arc<dyn Policy>>,
        scheduler: Option<Arc<dyn Scheduler>>,
        profile: DeploymentProfile,
    ) -> Arc<Self> {
        let budget = profile.budget();
        Arc::new(Self {
            budget,
            channels: Arc::new(tokio::sync::Semaphore::new(budget.channels)),
            next_channel: AtomicU64::new(1),
            started: Instant::now(),
            history: Mutex::default(),
            simulated_epoch: None,
            events: broadcast::channel(256).0,
            epoch: AtomicU64::new(0),
            suspended: AtomicBool::new(false),
            policy: policy.unwrap_or_else(|| Arc::new(DefaultPolicy)),
            scheduler: scheduler.unwrap_or_else(|| Arc::new(DefaultScheduler)),
            flows: Mutex::default(),
            limits: Mutex::default(),
            changes: tokio::sync::watch::channel(()).0,
            recovery_changed: tokio::sync::watch::channel(false).0,
            capacity_changed: tokio::sync::watch::channel(()).0,
            rate_cap: budget.bytes_per_second.into(),
            tuning: Arc::new(NetworkConditions::default().scheduler().into()),
        })
    }
    #[cfg(feature = "simulation")]
    pub(super) fn simulated() -> Result<Arc<Self>> {
        let mut runtime = Self::new(None, None, DeploymentProfile::default());
        Arc::get_mut(&mut runtime)
            .ok_or(Error::State)?
            .simulated_epoch = Some(Instant::now());
        Ok(runtime)
    }
    pub(crate) fn unix_ms(&self) -> Result<u64> {
        use std::time::SystemTime;
        let elapsed = if let Some(origin) = self.simulated_epoch {
            origin.elapsed()
        } else {
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|_| Error::State)?
        };
        elapsed.as_millis().try_into().map_err(|_| Error::State)
    }
    pub(super) fn limits(&self, id: Id) -> Result<PeerLimits> {
        Ok(self
            .limits
            .lock()
            .map_err(|_| Error::State)?
            .get(&id)
            .copied()
            .unwrap_or_default())
    }
    pub(super) fn available(&self, id: Id) -> Result<usize> {
        let flows = self.flows.lock().map_err(|_| Error::State)?;
        let free = flows
            .get(&id)
            .and_then(Weak::upgrade)
            .map_or(self.budget.channels_per_peer, |f| {
                f.channels.available_permits()
            });
        Ok(free.min(self.channels.available_permits()))
    }
    pub(crate) fn permits(&self, id: Id, kind: ChannelKind) -> Result<bool> {
        Ok((self.tuning.load(Ordering::Acquire).to_le_bytes()[3]
            & self.limits(id)?.channel_kinds
            & (1 << kind as u8))
            != 0)
    }
    pub(super) fn restrict(&self, id: Id, value: PeerLimits) -> Result<()> {
        if value.bytes_per_second != 0 && value.bytes_per_second < 16384 {
            return Err(Error::Configuration);
        }
        let flows = self.flows.lock().map_err(|_| Error::State)?;
        let mut limits = self.limits.lock().map_err(|_| Error::State)?;
        let previous = limits.get(&id).copied().unwrap_or_default();
        if value == previous {
            return Ok(());
        }
        if value == PeerLimits::default() {
            limits.remove(&id);
        } else {
            if limits.len() >= crate::mesh::LIMIT && !limits.contains_key(&id) {
                return Err(Error::Capacity);
            }
            limits.insert(id, value);
        }
        drop(limits);
        if let Some(flow) = flows.get(&id).and_then(Weak::upgrade) {
            flow.retune(value.cap(self.rate_cap.load(Ordering::Acquire)), false)?;
        }
        self.changes.send_replace(());
        if previous.channel_kinds & 1 == 0 && value.channel_kinds & 1 != 0 {
            self.wake_recovery();
        }
        Ok(())
    }
    pub(super) fn flow_resources(&self, out: &mut Vec<ResourceUse>) -> Result<()> {
        for flow in self
            .flows
            .lock()
            .map_err(|_| Error::State)?
            .values()
            .filter_map(Weak::upgrade)
        {
            let state = flow.state.lock().map_err(|_| Error::State)?;
            let mut add = |r, used, limit, action| {
                out.push(ResourceUse::new(
                    r,
                    Some(flow.peer.text()),
                    None,
                    used,
                    limit,
                    action,
                ))
            };
            add(
                ResourceKind::PeerChannels,
                self.budget.channels_per_peer - flow.channels.available_permits(),
                self.budget.channels_per_peer,
                "Reuse an existing channel or close one for this peer.",
            );
            add(
                ResourceKind::WriteTickets,
                flow.admissions.load(Ordering::Acquire),
                flow.waiting_limit,
                "Wait for the peer to drain queued writes. Interactive traffic has reserved tickets.",
            );
            add(
                ResourceKind::InFlightBytes,
                state.active,
                state.limit,
                "Wait for acknowledgements. The window adapts to measured delay and loss.",
            );
        }
        Ok(())
    }
    pub(super) fn apply_conditions(
        &self,
        conditions: NetworkConditions,
        value: u32,
        changed: bool,
    ) -> Result<()> {
        if value != 0 && value < 16384 {
            return Err(Error::Configuration);
        }
        let cap = conditions.ceiling(value, self.budget);
        self.tuning.store(conditions.scheduler(), Ordering::Release);
        let flows = self.flows.lock().map_err(|_| Error::State)?;
        self.rate_cap.store(cap, Ordering::Release);
        for flow in flows.values().filter_map(Weak::upgrade) {
            flow.retune(self.limits(flow.peer)?.cap(cap), changed)?;
        }
        Ok(())
    }
    pub(crate) fn problem(&self, op: Operation, key: &str, e: &Error) {
        if let Ok(mut h) = self.history.lock() {
            if h.problems.len() == 32 {
                h.problems.pop_front();
            }
            h.problems.push_back(Problem::explain(op, key, e));
        }
    }
    pub(crate) fn flow(&self, id: Id) -> Result<Arc<Flow>> {
        let rate = self
            .scheduler
            .bytes_per_second(id)
            .min(self.budget.bytes_per_second);
        if rate == 0 {
            return Err(Error::Configuration);
        }
        let mut flows = self.flows.lock().map_err(|_| Error::State)?;
        flows.retain(|_, flow| flow.strong_count() > 0);
        if let Some(flow) = flows.get(&id).and_then(Weak::upgrade) {
            return Ok(flow);
        }
        let cap = self
            .limits(id)?
            .cap(self.rate_cap.load(Ordering::Acquire))
            .min(rate);
        let flow = Arc::new(Flow {
            tuning: self.tuning.clone(),
            peer: id,
            scheduler: self.scheduler.clone(),
            rate,
            channels: Arc::new(tokio::sync::Semaphore::new(self.budget.channels_per_peer)),
            admissions: Default::default(),
            waiting_limit: self.budget.channels_per_peer * self.budget.messages_per_queue,
            maximum: self.budget.bytes_per_peer,
            notify: Notify::new(),
            state: Mutex::new(Budget {
                cap,
                pacing: cap,
                minimum: None,
                active: 0,
                limit: START.min(self.budget.bytes_per_peer),
                paced: Pace::default(),
                sampled: Instant::now(),
                delivered: 0,
                bandwidth: 0,
                next: Instant::now(),
                expedited_until: Instant::now(),
                serial: 0,
                waiting: BTreeMap::new(),
            }),
        });
        flows.insert(id, Arc::downgrade(&flow));
        Ok(flow)
    }
    pub(crate) fn record(&self, cause: &'static str, guidance: &'static str) {
        self.observe(None, cause, guidance)
    }
    pub(crate) fn observe(
        &self,
        channel: Option<u64>,
        cause: &'static str,
        guidance: &'static str,
    ) {
        if let Ok(mut h) = self.history.lock() {
            if h.observations.len() == 128 {
                h.observations.pop_front();
            }
            h.sequence = h.sequence.saturating_add(1);
            let sequence = h.sequence;
            h.observations.push_back(Observation {
                channel,
                sequence,
                elapsed_ms: self.started.elapsed().as_millis() as u64,
                cause,
                guidance,
            });
        }
    }
    pub(super) fn diagnostics(&self) -> Result<Diagnostics> {
        let history = self.history.lock().map_err(|_| Error::State)?;
        Ok(Diagnostics {
            channels_in_use: self
                .budget
                .channels
                .saturating_sub(self.channels.available_permits()),
            channel_limit: self.budget.channels,
            suspended: self.suspended.load(Ordering::Acquire),
            problems: history.problems.iter().cloned().collect(),
            observations: history.observations.iter().copied().collect(),
        })
    }
    pub(super) fn wake_recovery(&self) {
        self.recovery_changed.send_if_modified(|closed| !*closed);
    }
    pub(crate) fn signal(&self, event: NetworkEvent) {
        match &event {
            NetworkEvent::Suspended => {
                self.record("suspended", "Resume the network to reopen paths.")
            }
            NetworkEvent::Resumed => self.record("resumed", "Wait for peer authentication."),
            NetworkEvent::Shutdown => self.record("shutdown", "Build a new network to reconnect."),
            NetworkEvent::EnrollmentPending { .. } => self.record(
                "enrollment_pending",
                "Reconcile the saved enrollment before retrying.",
            ),
            NetworkEvent::Paired { .. } => self.record("paired", "Peer authentication succeeded."),
            NetworkEvent::Forgotten { .. } => {
                self.record("removed", "Review membership before reconnecting.")
            }
            NetworkEvent::MemberUpdated { .. } => {
                self.record("membership_changed", "Check the active access grant.")
            }
            NetworkEvent::Channel { .. } => {}
        }
        if !matches!(event, NetworkEvent::Channel { .. }) {
            self.changes.send_replace(());
        }
        match event {
            NetworkEvent::Shutdown => {
                self.recovery_changed.send_replace(true);
            }
            NetworkEvent::Paired { .. }
            | NetworkEvent::Resumed
            | NetworkEvent::MemberUpdated { .. } => self.wake_recovery(),
            _ => {}
        }
        let _ = self.events.send(event);
    }
    pub(crate) fn generation(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
}

// Timers wake a millisecond or two late. Without credit for that delay the
// timer resolution, not the pace, would limit fast paths.
const TIMER: Duration = Duration::from_millis(2);

/// Send times for one stream of frames.
#[derive(Default)]
pub(crate) struct Pace(Option<Instant>);
impl Pace {
    /// Reserve the next slot at `rate` bytes per second. Idle time earns at
    /// most three frames or one timer period of credit.
    pub(crate) fn reserve(&mut self, now: Instant, bytes: usize, rate: f64) -> Instant {
        if !rate.is_finite() || rate <= 0.0 {
            return now;
        }
        let burst = Duration::from_secs_f64((3600.0 / rate).min(60.0)).max(TIMER);
        let earliest = now.checked_sub(burst).unwrap_or(now);
        let at = self.0.map_or(now, |next| next.max(earliest));
        let delta = Duration::from_secs_f64((bytes as f64 / rate).min(60.0));
        self.0 = Some(at + delta);
        at
    }
}

// Peer window before the first delivery sample.
const START: usize = 256 * 1024;

struct Budget {
    cap: u32,
    pacing: u32,
    minimum: Option<Duration>,
    active: usize,
    sampled: Instant,
    delivered: u64,
    bandwidth: u64,
    paced: Pace,
    limit: usize,
    next: Instant,
    serial: u64,
    waiting: BTreeMap<u64, (Instant, u8, usize, Priority)>,
    expedited_until: Instant,
}
pub(crate) struct Flow {
    tuning: Arc<std::sync::atomic::AtomicU32>,
    peer: Id,
    pub(crate) channels: Arc<tokio::sync::Semaphore>,
    admissions: std::sync::atomic::AtomicUsize,
    waiting_limit: usize,
    maximum: usize,
    scheduler: Arc<dyn Scheduler>,
    rate: u32,
    state: Mutex<Budget>,
    notify: Notify,
}
pub(crate) struct Permit {
    flow: Arc<Flow>,
    ticket: u64,
    bytes: usize,
}
impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut s) = self.flow.state.lock() {
            s.waiting.remove(&self.ticket);
            s.active -= self.bytes;
        }
        self.flow.notify.notify_waiters();
    }
}
pub(crate) struct Admission<'a>(&'a std::sync::atomic::AtomicUsize);
impl Drop for Admission<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}
impl Flow {
    fn retune(&self, cap: u32, changed: bool) -> Result<()> {
        let mut s = self.state.lock().map_err(|_| Error::State)?;
        let old = s.cap;
        s.cap = cap.min(self.rate);
        if changed {
            s.minimum = None;
            s.bandwidth = 0;
            s.delivered = 0;
            s.sampled = Instant::now();
            s.limit = START.min(self.maximum);
            s.pacing = s.cap;
        } else if s.pacing == old {
            s.pacing = s.cap;
        }

        s.pacing = s.pacing.min(s.cap);
        self.notify.notify_waiters();
        Ok(())
    }

    // Bound the wait *before* reserving the outgoing channel. Tokio queues
    // reservation waiters separately from the bounded message buffer.
    pub(crate) fn admit(&self, priority: Priority) -> Result<Admission<'_>> {
        let limit = if priority == Priority::Interactive {
            self.waiting_limit
        } else {
            self.waiting_limit - self.waiting_limit / 4
        };
        self.admissions
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < limit).then_some(n + 1)
            })
            .map_err(|_| Error::Capacity)?;
        Ok(Admission(&self.admissions))
    }

    // Reserve one packet at a time. A large send cannot book a whole window
    // ahead of another channel. The pump keeps servicing inbound ACKs meanwhile.
    pub(crate) fn schedule(&self, bytes: usize) -> Result<Instant> {
        let mut s = self.state.lock().map_err(|_| Error::State)?;
        let now = Instant::now();
        let rate = f64::from(s.pacing);
        Ok(s.paced.reserve(now, bytes, rate))
    }
    pub(crate) fn metrics(&self) -> Result<(usize, u64, u32)> {
        let s = self.state.lock().map_err(|_| Error::State)?;
        Ok((s.limit, s.bandwidth, s.pacing))
    }
    pub(crate) fn feedback(&self, sample: Option<(u64, Option<Duration>)>) {
        if let Ok(mut s) = self.state.lock() {
            if let Some((bytes, rtt)) = sample {
                s.delivered = s.delivered.saturating_add(bytes);
                let elapsed = s.sampled.elapsed();
                if let Some(observed) = rtt {
                    s.minimum = Some(s.minimum.map_or(observed, |base| base.min(observed)));
                }
                let rtt = rtt.unwrap_or(Duration::from_millis(50));
                if elapsed >= rtt.max(Duration::from_millis(20)) {
                    let rate = (s.delivered as f64 / elapsed.as_secs_f64())
                        .min(f64::from(self.rate)) as u64;
                    // Follow a faster path at once and a slower one gradually.
                    s.bandwidth = if rate >= s.bandwidth {
                        rate
                    } else {
                        (3 * s.bandwidth + rate) / 4
                    };
                    s.sampled = Instant::now();
                    s.delivered = 0;
                }
                if s.bandwidth == 0 {
                    // Before the first bandwidth window closes, hold the initial
                    // START window without collapsing to 2 messages or inflating
                    // blindly to `self.maximum`.
                    s.limit = START.min(self.maximum);
                } else {
                    // Two delay products plus room for one whole application
                    // message. Discount queueing so bulk data cannot build a
                    // deep buffer and bloat RSS or tail latency.
                    let trip = s.minimum.map_or(rtt, |base| rtt.min(2 * base.max(TIMER)));
                    let target = (crate::MAX_MESSAGE
                        + (2.0 * s.bandwidth as f64 * trip.as_secs_f64()) as usize)
                        .clamp(
                            2 * crate::MAX_MESSAGE,
                            self.maximum.max(2 * crate::MAX_MESSAGE),
                        )
                        .min(self.maximum);
                    s.limit = (s.limit + bytes as usize).min(target);
                }
            }
            // Each channel's congestion window answers loss. This limit only
            // shares the peer between channels.
            let limits = self.scheduler.adjust(
                FlowSample {
                    peer: self.peer,
                    lost: sample.is_none(),
                    rtt: sample.and_then(|(_, r)| r),
                    minimum_rtt: s.minimum,
                    delivered_bytes_per_second: s.bandwidth,
                },
                FlowLimits {
                    window_bytes: s.limit,
                    bytes_per_second: s.cap,
                },
            );
            s.limit = limits
                .window_bytes
                .clamp(crate::MAX_MESSAGE.min(self.maximum), self.maximum);
            s.pacing = limits.bytes_per_second.clamp(1, s.cap);
        }
        self.notify.notify_waiters();
    }
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        priority: Priority,
        bytes: usize,
    ) -> Result<Permit> {
        let weight = match self.tuning.load(Ordering::Acquire).to_le_bytes()[priority as usize] {
            0 => self.scheduler.weight(priority).clamp(1, 16),
            value => value,
        };
        let bytes = bytes.max(64);
        let ticket = {
            let mut s = self.state.lock().map_err(|_| Error::State)?;
            let reserve = if priority == Priority::Interactive {
                0
            } else {
                self.waiting_limit / 4
            };
            if s.waiting.len() >= self.waiting_limit - reserve {
                return Err(Error::Capacity);
            }
            s.serial = s.serial.checked_add(1).ok_or(Error::Capacity)?;
            let ticket = s.serial;
            s.waiting
                .insert(ticket, (Instant::now(), weight, bytes, priority));
            ticket
        };
        let mut permit = Permit {
            flow: self.clone(),
            ticket,
            bytes: 0,
        };
        loop {
            let wake = self.notify.notified();
            let delay = {
                let mut s = self.state.lock().map_err(|_| Error::State)?;
                let now = Instant::now();
                let winner = s
                    .waiting
                    .iter()
                    .filter(|(_, (_, _, cost, class))| {
                        // Keep a bounded window for interactive messages. One
                        // full legal message must always fit on an idle flow.
                        let limit = match class {
                            Priority::Interactive => s.limit + 4800,
                            Priority::Normal => s.limit,
                            Priority::Background => s
                                .limit
                                .saturating_sub((s.limit / 8).min(16384))
                                .max(crate::MAX_MESSAGE),
                        };
                        s.active + cost <= limit
                    })
                    .max_by_key(|(id, (start, weight, _, _))| {
                        (
                            (now.duration_since(*start).as_millis() / 10 + u128::from(*weight))
                                .min(16),
                            std::cmp::Reverse(**id),
                        )
                    })
                    .map(|(id, _)| *id);
                // One interactive packet burst may borrow time from the next
                // admission. Charge all bytes to the same pacing clock.
                let expedite =
                    priority == Priority::Interactive && bytes <= 4800 && now >= s.expedited_until;
                if winner != Some(ticket) {
                    None
                } else if s.next > now && !expedite {
                    Some(s.next)
                } else {
                    // Allow a short burst after a late timer, then charge each admitted message to the shared clock.
                    let interval = Duration::from_secs_f64(bytes as f64 / f64::from(s.pacing));
                    s.next = s
                        .next
                        .max(now.checked_sub(Duration::from_millis(2)).unwrap_or(now))
                        + interval;
                    if expedite {
                        s.expedited_until = s.next;
                    }
                    s.waiting.remove(&ticket);
                    s.active += bytes;
                    permit.bytes = bytes;
                    self.notify.notify_waiters();
                    return Ok(permit);
                }
            };
            if let Some(at) = delay {
                tokio::select! {_=wake=>(),_=tokio::time::sleep_until(at)=>()}
            } else {
                tokio::select! {_=wake=>(),_=tokio::time::sleep(Duration::from_millis(10))=>()}
            }
        }
    }
}

/// Aggregate pressure without identifiers, destinations or message data.
#[derive(Debug, Serialize)]
pub struct Pressure {
    pub base_preferences: crate::PathPreferences,
    pub conditions: NetworkConditions,
    pub rate_limit: u32,
    pub active_channels: usize,
    pub channel_limit: usize,
    pub queued_writes: usize,
    pub in_flight_bytes: usize,
    pub write_limit_per_peer: usize,
    pub jobs: usize,
    pub job_limit: usize,
    pub blocked: usize,
    pub writer_streams: usize,
    pub paths: crate::PathUsage,
    pub preferences: crate::PathPreferences,
}
impl LeyNet {
    pub fn pressure(&self) -> Result<Pressure> {
        let budget = self.resource_budget();
        let (jobs, blocked, writer_streams, paths, preferences, base_preferences, conditions) = {
            let s = self.lock()?;
            (
                s.store.jobs.len(),
                s.store.lifecycle.blocked.len(),
                s.store.lifecycle.stream_count(),
                s.host.path_usage()?,
                s.host.preferences,
                s.preferences,
                s.conditions,
            )
        };
        let mut queued_writes = 0;
        let mut in_flight_bytes = 0;
        let flows = self.runtime.flows.lock().map_err(|_| Error::State)?;
        for flow in flows.values().filter_map(Weak::upgrade) {
            let state = flow.state.lock().map_err(|_| Error::State)?;
            queued_writes += flow.admissions.load(Ordering::Acquire);
            in_flight_bytes += state.active;
        }
        Ok(Pressure {
            base_preferences,
            conditions,
            rate_limit: self.runtime.rate_cap.load(Ordering::Acquire),
            active_channels: budget
                .channels
                .saturating_sub(self.runtime.channels.available_permits()),
            channel_limit: budget.channels,
            queued_writes,
            in_flight_bytes,
            write_limit_per_peer: budget.channels_per_peer * budget.messages_per_queue,
            jobs,
            job_limit: recovery::JOB_LIMIT,
            blocked,
            writer_streams,
            paths,
            preferences,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn lifecycle_writer_admission_reserves_interactive_capacity_and_reclaims_cancelled_tickets()
    -> Result<()> {
        let rt = Runtime::new(None, None, DeploymentProfile::Constrained);
        let flow = rt.flow(Id::from_bytes([1; 8]))?;
        let tickets = (0..6)
            .map(|_| flow.admit(Priority::Background))
            .collect::<Result<Vec<_>>>()?;
        assert!(matches!(flow.admit(Priority::Normal), Err(Error::Capacity)));
        drop(flow.admit(Priority::Interactive)?);
        drop(tickets);
        assert_eq!(flow.admissions.load(Ordering::Acquire), 0);
        let occupied = flow.acquire(Priority::Normal, flow.maximum).await?;
        let mut waits = vec![];
        for _ in 0..6 {
            let mut request = Box::pin(flow.acquire(Priority::Background, 4096));
            assert!(futures_util::poll!(&mut request).is_pending());
            waits.push(request);
        }
        assert!(matches!(
            flow.acquire(Priority::Normal, 4096).await,
            Err(Error::Capacity)
        ));
        let expedited = flow.acquire(Priority::Interactive, 4096).await?;
        let mut interactive = Box::pin(flow.acquire(Priority::Interactive, 4096));
        assert!(futures_util::poll!(&mut interactive).is_pending());
        drop(expedited);
        drop(waits);
        drop(occupied);
        drop(interactive.await?);
        assert!(
            flow.state
                .lock()
                .map_err(|_| Error::State)?
                .waiting
                .is_empty()
        );
        Ok(())
    }
    #[test]
    fn scheduler_limits_and_observation_retention() -> Result<()> {
        struct Override;
        impl Scheduler for Override {
            fn adjust(&self, signal: FlowSample, recommended: FlowLimits) -> FlowLimits {
                if signal.lost {
                    return recommended;
                }
                assert_eq!(signal.minimum_rtt, Some(Duration::from_millis(5)));
                FlowLimits {
                    window_bytes: 0,
                    bytes_per_second: u32::MAX,
                }
            }
        }
        let rt = Runtime::new(None, Some(Arc::new(Override)), DeploymentProfile::Mobile);
        let flow = rt.flow(Id::from_bytes([5; 8]))?;
        flow.feedback(None);
        assert_eq!(flow.metrics()?.2, rt.budget.bytes_per_second);
        flow.feedback(Some((1024, Some(Duration::from_millis(5)))));
        assert_eq!(flow.metrics()?.0, crate::MAX_MESSAGE);
        assert_eq!(flow.metrics()?.2, rt.budget.bytes_per_second);
        for i in 1..=132 {
            rt.observe(Some(i), "ready", "Connected");
        }
        let history = rt.diagnostics()?.observations;
        assert_eq!(history.len(), 128);
        assert_eq!(history[0].channel, Some(5));
        assert_eq!(history[127].sequence, 132);
        Ok(())
    }

    #[test]
    fn pace_reserve_guards_non_finite_and_non_positive_rates() {
        let now = Instant::now();
        let mut pace = Pace::default();
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(pace.reserve(now, 1024, bad), now);
        }
        // Very small positive rate clamps duration cleanly without overflowing Duration.
        let slot = pace.reserve(now, 1_000_000, 1e-300);
        assert_eq!(slot, now);
    }
}

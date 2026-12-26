//! Negotiated named channels. What both ends must do alike is in the core. This
//! adds queues, pacing and receipts, for the live host and the deterministic
//! simulator. Each channel owns one inbox.
use crate::waiting::Mutex as StdMutex;
use crate::{
    ChannelHandle, ChannelInbound, ChannelKind, Error, NetworkEvent, Peer, Result,
    application::{
        Settings,
        runtime::{Flow, Permit},
    },
    channel::{
        ChannelSession, FrameKind,
        named::{Binding, Channel, Output, Step},
    },
    compat::Protocol,
    mesh::PeerState,
};
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    sync::{Arc, mpsc::RecvTimeoutError},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, mpsc, oneshot};

mod pump;
use pump::Pump;

pub use crate::channel::named::{MAX_MESSAGE, Message};
/// Largest burst of paced frames before the pump looks at its other work.
const BURST: usize = 32;
const OPEN_LIMIT: Duration = Duration::from_secs(30);
/// How long a new channel waits for an earlier one with its name to end. Dropping
/// that one does not wait for it.
const ENDING: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelState {
    #[default]
    Opening,
    Ready,
    Reconnecting,
    Denied,
    Unavailable,
    Closed,
    DeliveryUncertain,
}

#[derive(Clone, Copy, Default, Debug, Serialize)]
pub struct ChannelStats {
    pub observation_id: u64,
    pub state: ChannelState,
    pub queue_capacity: usize,
    pub peer_window_bytes: usize,
    pub delivered_bytes_per_second: u64,
    pub pacing_queue: usize,
    pub waiting_writes: usize,
    pub unread_messages: usize,
    pub path_revision: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub sent: u64,
    pub received: u64,
    pub retransmitted_frames: u64,
    pub fast_retransmitted_frames: u64,
    pub pacing_bytes_per_second: u32,
    pub dropped: u64,
    pub backpressure: u64,
    pub reconnects: u64,
    pub smoothed_rtt_us: Option<u64>,
    pub retransmit_ms: u64,
    pub congestion_window: usize,
    pub inflight_frames: usize,
    pub queued_frames: usize,
    pub ready: bool,
}

const WAITING: u8 = 0;
const SUBMITTED: u8 = 1;
const CANCELLED: u8 = 2;
struct Delivery {
    epoch: u64,
    expires: u64,
    revision: u64,
    generation: u64,
    message: Message,
}

/// A message that the channel has not reported as delivered yet.
struct Pending {
    len: u64,
    /// Its first frame, until that has left this device. Before that the peer
    /// cannot have the whole message, so it can take another path.
    first: Option<u32>,
    write: Write,
}
struct Write {
    // A dropped send() withdraws a message that has not left. A queued one stays.
    withdraw: bool,
    permit: Permit,
    state: Option<Arc<AtomicU8>>,
    ticket: u64,
    expires: u64,
    message: Message,
    done: oneshot::Sender<Result<()>>,
}

/// Delivery of one message accepted by [`MessageChannel::queue`].
#[must_use = "a dropped receipt hides a failed delivery"]
pub struct Receipt {
    done: oneshot::Receiver<Result<()>>,
    state: Option<Arc<AtomicU8>>,
    deadline: Option<tokio::time::Instant>,
}
impl Receipt {
    /// Reliable completion means cumulative peer ACK. Datagram completion
    /// means local submission.
    pub async fn delivered(self) -> Result<()> {
        let state = self.state;
        let done = async {
            self.done.await.unwrap_or_else(|_| {
                let submitted = state
                    .as_ref()
                    .is_some_and(|s| s.load(Ordering::Acquire) == SUBMITTED);
                Err(if submitted {
                    Error::DeliveryUncertain
                } else {
                    Error::State
                })
            })
        };
        match self.deadline {
            None => done.await,
            Some(end) => tokio::time::timeout_at(end, done)
                .await
                .unwrap_or_else(|_| {
                    let submitted = state
                        .as_ref()
                        .is_some_and(|s| s.swap(CANCELLED, Ordering::AcqRel) == SUBMITTED);
                    if submitted {
                        Err(Error::DeliveryUncertain)
                    } else {
                        Err(Error::Expired)
                    }
                }),
        }
    }
}

pub struct MessageChannel {
    kind: ChannelKind,
    settings: Settings,
    flow: Arc<Flow>,
    /// Whether messages can leave now. The pump keeps this up to date.
    open: Arc<AtomicBool>,
    latest: Arc<AtomicU64>,
    replacement: Arc<StdMutex<Option<Delivery>>>,
    spare_payloads: Arc<StdMutex<Vec<Vec<u8>>>>,
    outgoing: mpsc::Sender<Write>,
    incoming: Mutex<mpsc::Receiver<Delivery>>,
    stats: Arc<StdMutex<ChannelStats>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
    peer: Peer,
}

impl MessageChannel {
    pub fn peer(&self) -> &Peer {
        &self.peer
    }
    pub fn kind(&self) -> ChannelKind {
        self.kind
    }
    pub(crate) async fn open_stream(peer: Peer, name: &str, stream: u32) -> Result<Self> {
        if stream == 0 {
            return Err(Error::Configuration);
        }
        Self::configured(
            peer,
            ChannelKind::Stream,
            name,
            Some(stream),
            Settings::default(),
        )
        .await
    }
    pub(crate) async fn configured(
        peer: Peer,
        kind: ChannelKind,
        name: &str,
        stream: Option<u32>,
        settings: Settings,
    ) -> Result<Self> {
        let binding = Binding::new(kind, name, stream)?;
        if settings
            .expiry
            .is_some_and(|d| d.as_millis() == 0 || d > Duration::from_secs(86400))
        {
            return Err(Error::Configuration);
        }
        if !peer.network.runtime.permits(peer.id, kind)?
            || !peer
                .network
                .runtime
                .policy
                .allow_channel(peer.id, name, kind)
        {
            return Err(Error::Denied);
        }
        let flow = peer.network.runtime.flow(peer.id)?;
        let slots = peer
            .network
            .runtime
            .channels
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                peer.network.runtime.problem(
                    crate::Operation::Channel,
                    "channels",
                    &Error::Capacity,
                );
                Error::Capacity
            })?;
        let peer_slot = flow.channels.clone().try_acquire_owned().map_err(|_| {
            peer.network.runtime.problem(
                crate::Operation::Channel,
                "peer_channels",
                &Error::Capacity,
            );
            Error::Capacity
        })?;
        let queue = match settings.priority {
            crate::Priority::Interactive if kind.unreliable() => 2,
            _ => peer.network.resource_budget().messages_per_queue,
        };
        let latest = Arc::new(AtomicU64::new(0));
        let replacement = Arc::new(StdMutex::new(None));
        let spare_payloads = Arc::new(StdMutex::new(Vec::new()));
        let (outgoing, writes) = mpsc::channel(queue);
        let (delivery, incoming) = mpsc::channel(queue);
        let (stop, quit) = oneshot::channel();
        let (ready, opened) = oneshot::channel();
        let open = Arc::new(AtomicBool::new(false));
        let observation_id = peer
            .network
            .runtime
            .next_channel
            .fetch_add(1, Ordering::Relaxed);
        let stats = Arc::new(StdMutex::new(ChannelStats {
            observation_id,
            ..Default::default()
        }));
        let mut pump = Pump {
            observation_id,
            kind,
            settings,
            flow: flow.clone(),
            open: open.clone(),
            latest: latest.clone(),
            replacement: replacement.clone(),
            spare_payloads: spare_payloads.clone(),
            epoch: 0,
            binding,
            peer: peer.clone(),
            held: VecDeque::new(),
            writes,
            delivery,
            stats: stats.clone(),
            ready: Some(ready),
            pending: VecDeque::new(),
            paced: VecDeque::new(),
            pace: Default::default(),
            quit,
        };
        let task = tokio::spawn(async move {
            let leases = (slots, peer_slot);
            let result = pump.run().await;
            // Closed before anyone hears of it, so that whoever tries again at
            // once opens a new channel instead of using this one.
            pump.writes.close();
            if let Ok(mut stats) = pump.stats.lock() {
                stats.ready = false;
                stats.state = match &result {
                    _ if pump.uncertain() => ChannelState::DeliveryUncertain,
                    Ok(()) => ChannelState::Closed,
                    Err(Error::Denied | Error::NoRoute) => ChannelState::Denied,
                    Err(_) => ChannelState::Unavailable,
                };
            }
            if let Ok(stats) = pump.stats.lock() {
                pump.event(stats.state);
            }
            drop(leases);
            pump.peer.network.runtime.capacity_changed.send_replace(());
            let reason = result.err().unwrap_or(Error::State);
            if let Some(ready) = pump.ready.take() {
                let _ = ready.send(Err(reason));
            }
            for pending in pump.pending.drain(..) {
                let _ = pending.write.done.send(Err(match pending.first {
                    None => Error::DeliveryUncertain,
                    Some(_) => Error::State,
                }));
            }
            // A send that waited for room can still have its place in the queue.
            // Nobody would look at what it puts there, nor free the room for it.
            let mut writes = pump.into_writes();
            while writes.recv().await.is_some() {}
        });
        opened.await.map_err(|_| Error::State)??;
        Ok(Self {
            kind,
            settings,
            flow,
            open,
            latest,
            replacement,
            spare_payloads,
            outgoing,
            incoming: Mutex::new(incoming),
            stats,
            stop: Some(stop),
            task: Some(task),
            peer,
        })
    }
    /// Reliable completion means cumulative peer ACK. Datagram completion means local submission.
    pub async fn send(&self, data: impl AsRef<[u8]>) -> Result<()> {
        self.send_on(1, data).await
    }
    pub async fn send_on(&self, stream_id: u32, data: impl AsRef<[u8]>) -> Result<()> {
        self.submit(stream_id, data.as_ref(), None).await
    }
    pub async fn send_with_deadline(
        &self,
        data: impl AsRef<[u8]>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.send_on_with_deadline(1, data, deadline).await
    }
    pub async fn send_on_with_deadline(
        &self,
        stream_id: u32,
        data: impl AsRef<[u8]>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        self.submit(stream_id, data.as_ref(), Some(deadline)).await
    }
    async fn submit(
        &self,
        stream_id: u32,
        data: &[u8],
        deadline: Option<tokio::time::Instant>,
    ) -> Result<()> {
        self.submit_inner(stream_id, data, deadline)
            .await
            .inspect_err(|e| {
                let key = self
                    .stats
                    .lock()
                    .map(|s| s.observation_id.to_string())
                    .unwrap_or_default();
                self.peer
                    .network
                    .runtime
                    .problem(crate::Operation::Channel, &key, e);
            })
    }
    /// Queue a message behind earlier ones without waiting for the peer.
    /// Returns once the channel has room. Await the [`Receipt`] to learn of
    /// delivery, or drop it if a later message confirms this one: receipts
    /// complete in order. Use this instead of [`send`](Self::send) in a loop,
    /// which moves one message per round trip.
    pub async fn queue(&self, data: impl AsRef<[u8]>) -> Result<Receipt> {
        self.queue_on(1, data).await
    }
    pub async fn queue_on(&self, stream_id: u32, data: impl AsRef<[u8]>) -> Result<Receipt> {
        self.start(stream_id, data.as_ref(), None, false).await
    }
    async fn submit_inner(
        &self,
        stream_id: u32,
        data: &[u8],
        deadline: Option<tokio::time::Instant>,
    ) -> Result<()> {
        self.start(stream_id, data, deadline, true)
            .await?
            .delivered()
            .await
    }
    async fn start(
        &self,
        stream_id: u32,
        data: &[u8],
        deadline: Option<tokio::time::Instant>,
        withdraw: bool,
    ) -> Result<Receipt> {
        if data.len() > MAX_MESSAGE
            || !(1..=crate::channel::MAX_CONCURRENT_STREAMS as u32).contains(&stream_id)
            || self.kind.unreliable()
                && (stream_id != 1 || data.len() > crate::channel::MAX_FRAME_PAYLOAD)
        {
            return Err(Error::Packet);
        }
        let now = tokio::time::Instant::now();
        let deadline = match (deadline, self.settings.expiry.map(|ttl| now + ttl)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if deadline.is_some_and(|t| t <= now) {
            return Err(Error::Expired);
        }
        let expires = match self.settings.expiry {
            Some(ttl) => self
                .peer
                .network
                .runtime
                .unix_ms()?
                .saturating_add(ttl.as_millis() as u64),
            None => 0,
        };
        let admission = self.flow.admit(self.settings.priority).inspect_err(|e| {
            self.peer
                .network
                .runtime
                .problem(crate::Operation::Channel, "write_tickets", e)
        })?;
        let state = withdraw.then(|| Arc::new(AtomicU8::new(WAITING)));
        let ticket = self
            .latest
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
            .map_err(|_| Error::Capacity)?
            + 1;
        let send = async {
            let slot = self.outgoing.reserve().await.map_err(|_| Error::State)?;
            let room = self
                .flow
                .acquire(self.settings.priority, data.len(), &self.open);
            let permit = tokio::select! {
                biased;
                permit = room => permit?,
                () = self.outgoing.closed() => return Err(Error::State),
            };
            drop(admission);
            let (done, rx) = oneshot::channel();
            let mut payload = self
                .spare_payloads
                .lock()
                .ok()
                .and_then(|mut pool| pool.pop())
                .unwrap_or_default();
            payload.clear();
            payload.extend_from_slice(data);
            slot.send(Write {
                withdraw,
                permit,
                state: state.clone(),
                ticket,
                expires,
                message: Message { stream_id, payload },
                done,
            });
            Ok(Receipt {
                done: rx,
                state,
                deadline,
            })
        };
        match deadline {
            None => send.await,
            Some(end) => tokio::time::timeout_at(end, send)
                .await
                .unwrap_or(Err(Error::Expired)),
        }
    }
    /// Messages worth keeping in flight at once.
    pub(crate) fn depth(&self) -> usize {
        2 * self.outgoing.max_capacity()
    }
    pub async fn receive(&self) -> Result<Vec<u8>> {
        Ok(self.receive_message().await?.payload)
    }
    pub async fn receive_message(&self) -> Result<Message> {
        let mut rx = self.incoming.lock().await;
        loop {
            let mut entry = rx.recv().await.ok_or(Error::Unavailable)?;
            {
                let mut stats = self.stats.lock().map_err(|_| Error::State)?;
                stats.unread_messages -= 1;
                if self.kind == ChannelKind::Latest
                    && let Some(new) = self.replacement.lock().map_err(|_| Error::State)?.take()
                {
                    entry = new;
                }
                if stats.reconnects != entry.generation
                    || self.peer.network.runtime.generation() != entry.epoch
                {
                    return Err(Error::State);
                }
                if entry.expires != 0 && entry.expires <= self.peer.network.runtime.unix_ms()? {
                    stats.dropped += 1;
                    continue;
                }
            }
            if self.peer.online_revision()? != Some(entry.revision) {
                return Err(Error::State);
            }
            return Ok(entry.message);
        }
    }
    pub fn stats(&self) -> Result<ChannelStats> {
        let mut stats = *self.stats.lock().map_err(|_| Error::State)?;
        stats.queue_capacity = self.outgoing.max_capacity();
        stats.waiting_writes += stats.queue_capacity - self.outgoing.capacity();
        Ok(stats)
    }
    pub(crate) fn terminated(&self) -> bool {
        self.outgoing.is_closed()
    }
    pub(crate) fn termination(&self) -> impl Future<Output = ()> + Send + 'static {
        let tx = self.outgoing.clone();
        async move { tx.closed().await }
    }
    pub async fn close(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for MessageChannel {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

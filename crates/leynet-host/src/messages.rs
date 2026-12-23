//! Negotiated named channels. Session transitions take explicit time and are shared
//! by the live host and the deterministic simulator. Each channel owns one inbox.
use crate::{
    ChannelHandle, ChannelInbound, ChannelKind, Error, NetworkEvent, Peer, Result,
    application::{
        Settings,
        runtime::{Flow, Permit},
    },
    channel::routed::Datagram,
    channel::{
        AppScope, ChannelEvent, ChannelFrame, ChannelProfile, ChannelSession, FrameKind,
        random_channel_id,
        routed::{Event, Exchange, Route},
    },
    compat::Protocol,
    identity::Id,
    mesh::PeerState,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicU8, AtomicU64, Ordering},
    sync::{Arc, Mutex as StdMutex, mpsc::RecvTimeoutError},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, mpsc, oneshot};

pub const MAX_MESSAGE: usize = 65536;
const BIND: u32 = u32::MAX;
/// Largest burst of paced frames before the pump looks at its other work.
const BURST: usize = 16;
// Every message admitted to one channel, split into frames.
const MAX_QUEUED_FRAMES: usize = 32 * MAX_MESSAGE.div_ceil(crate::channel::MAX_FRAME_PAYLOAD);
const RETRY: Duration = Duration::from_millis(250);
const OPEN_LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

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

#[derive(Clone)]
pub(crate) struct Binding {
    name: String,
    pub(crate) scope: AppScope,
    pub(crate) route: Route,
    bytes: Vec<u8>,
}
impl Binding {
    pub(crate) fn new(kind: u8, name: &str, stream: Option<u32>) -> Result<Self> {
        if !(1..=128).contains(&name.len()) || !name.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(Error::Configuration);
        }
        let mut bytes = b"LNB1".to_vec();
        bytes.push(kind);
        if let Some(id) = stream {
            bytes.extend(id.to_be_bytes())
        }
        bytes.extend_from_slice(name.as_bytes());
        // Only a routing hint. Verify every byte on both peers before delivering data.
        let hash = Sha256::digest(&bytes);
        let tag = hash[0].max(1);
        let mut route = [0; 16];
        route.copy_from_slice(&hash[..16]);
        Ok(Self {
            name: name.into(),
            scope: AppScope::from_wire_tag(tag)?,
            route,
            bytes,
        })
    }
}

#[derive(Default)]
struct Output {
    frames: Vec<Vec<u8>>,
    messages: Vec<Message>,
}

struct Driver {
    local: Id,
    peer: Id,
    revision: u64,
    binding: Binding,
    session: Option<ChannelSession>,
    last_open: Option<Instant>,
    sent_binding: bool,
    remote_bound: bool,
    ready: bool,
    window: u16,
    retries: u64,
}

impl Driver {
    fn new(local: Id, peer: Id, revision: u64, binding: Binding, window: u16) -> Self {
        Self {
            local,
            peer,
            revision,
            binding,
            session: None,
            last_open: None,
            sent_binding: false,
            remote_bound: false,
            ready: false,
            window,
            retries: 0,
        }
    }
    fn session(&self, id: u32) -> Result<ChannelSession> {
        ChannelSession::new(
            self.peer,
            self.binding.scope,
            self.revision,
            id,
            ChannelProfile {
                max_message_bytes: MAX_MESSAGE,
                initial_credit: self.window,
                max_outbound_queue: usize::from(self.window) + MAX_QUEUED_FRAMES,
                retransmit_interval: RETRY,
                max_retransmits: 40,
            },
        )
        .map(ChannelSession::with_congestion_control)
    }
    fn pending(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|s| s.inflight_count() != 0 || s.queued_count() != 0)
    }
    fn tick(&mut self, now: Instant) -> Result<Output> {
        let mut out = Output::default();
        if self.local < self.peer
            && !self.sent_binding
            && self
                .last_open
                .is_none_or(|t| now.saturating_duration_since(t) >= RETRY)
        {
            if self.session.is_none() {
                self.session = Some(self.session(random_channel_id()?)?);
            } else {
                self.retries += 1;
            }
            self.last_open = Some(now);
            out.frames
                .push(self.session.as_mut().ok_or(Error::State)?.open_frame()?);
        }
        if let Some(session) = &mut self.session {
            let retry = session.poll_retransmits(now)?;
            self.retries += retry.len() as u64;
            out.frames.extend(retry);
        }
        Ok(out)
    }
    fn input(&mut self, frame: ChannelFrame, revision: u64, now: Instant) -> Result<Output> {
        if revision != self.revision {
            return Err(Error::State);
        }
        let mut out = Output::default();

        if self.session.is_none() {
            if self.local < self.peer || frame.kind != FrameKind::Open {
                return Ok(out);
            }
            self.session = Some(self.session(frame.channel_id)?);
        }
        let session = self.session.as_mut().ok_or(Error::State)?;
        if frame.channel_id != session.channel_id() {
            return Ok(out);
        }
        if frame.kind == FrameKind::Open && self.local < self.peer {
            return Err(Error::State);
        }
        match session.receive_decoded(frame, revision, now)? {
            ChannelEvent::Opened { ack_frame } | ChannelEvent::AckOnly { ack_frame } => {
                out.frames.push(ack_frame)
            }
            ChannelEvent::OutboundReady { frames } => out.frames.extend(frames),
            ChannelEvent::Messages {
                messages,
                ack_frame,
            } => {
                for m in messages {
                    if !self.remote_bound {
                        if m.stream_id != BIND || m.payload != self.binding.bytes {
                            return Err(Error::Denied);
                        }
                        self.remote_bound = true;
                    } else {
                        if !(1..=crate::channel::MAX_CONCURRENT_STREAMS as u32)
                            .contains(&m.stream_id)
                        {
                            return Err(Error::Packet);
                        }
                        out.messages.push(Message {
                            stream_id: m.stream_id,
                            payload: m.payload,
                        });
                    }
                }
                out.frames.push(ack_frame);
            }
            ChannelEvent::Closed | ChannelEvent::RemoteError { .. } => {
                return Err(Error::Unavailable);
            }
            ChannelEvent::ChannelReset(_) | ChannelEvent::StreamCancelled { .. } => {
                return Err(Error::State);
            }
        }
        if !self.sent_binding {
            out.frames
                .extend(session.send_message(BIND, &self.binding.bytes, false, now)?);
            self.sent_binding = true;
        }
        self.ready |= self.remote_bound && !self.pending();
        Ok(out)
    }
    fn send(&mut self, message: &Message, now: Instant) -> Result<Output> {
        if !self.ready {
            return Err(Error::State);
        }
        let frames = self.session.as_mut().ok_or(Error::State)?.send_message(
            message.stream_id,
            &message.payload,
            true,
            now,
        )?;
        Ok(Output {
            frames,
            ..Output::default()
        })
    }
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

struct Pending {
    last: u32,
    len: u64,
    deadline: Instant,
    done: oneshot::Sender<Result<()>>,
    _permit: Permit,
}
struct Write {
    // A dropped send() withdraws a message that has not left. A queued one stays.
    withdraw: bool,
    permit: Permit,
    state: Arc<AtomicU8>,
    ticket: u64,
    expires: u64,
    message: Message,
    done: oneshot::Sender<Result<()>>,
}

/// Delivery of one message accepted by [`MessageChannel::queue`].
#[must_use = "a dropped receipt hides a failed delivery"]
pub struct Receipt {
    done: oneshot::Receiver<Result<()>>,
    state: Arc<AtomicU8>,
    deadline: Option<tokio::time::Instant>,
}
impl Receipt {
    /// Reliable completion means cumulative peer ACK. Datagram completion
    /// means local submission.
    pub async fn delivered(self) -> Result<()> {
        let state = self.state;
        let done = async {
            self.done.await.unwrap_or_else(|_| {
                Err(if state.load(Ordering::Acquire) == SUBMITTED {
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
                    if state.swap(CANCELLED, Ordering::AcqRel) == SUBMITTED {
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
    latest: Arc<AtomicU64>,
    replacement: Arc<StdMutex<Option<Delivery>>>,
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
        let binding = Binding::new(kind as u8, name, stream)?;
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
        let (outgoing, writes) = mpsc::channel(queue);
        let (delivery, incoming) = mpsc::channel(queue);
        let (stop, quit) = oneshot::channel();
        let (ready, opened) = oneshot::channel();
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
            latest: latest.clone(),
            replacement: replacement.clone(),
            epoch: 0,
            binding,
            peer: peer.clone(),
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
                    _ if !pump.pending.is_empty() => ChannelState::DeliveryUncertain,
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
                let _ = pending.done.send(Err(Error::DeliveryUncertain));
            }
        });
        opened.await.map_err(|_| Error::State)??;
        Ok(Self {
            kind,
            settings,
            flow,
            latest,
            replacement,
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
        let state = Arc::new(AtomicU8::new(WAITING));
        let ticket = self
            .latest
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
            .map_err(|_| Error::Capacity)?
            + 1;
        let send = async {
            let slot = self.outgoing.reserve().await.map_err(|_| Error::State)?;
            let permit = self
                .flow
                .acquire(self.settings.priority, data.len())
                .await?;
            drop(admission);
            let (done, rx) = oneshot::channel();
            slot.send(Write {
                withdraw,
                permit,
                state: state.clone(),
                ticket,
                expires,
                message: Message {
                    stream_id,
                    payload: data.to_vec(),
                },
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
            let status = self.peer.status()?;
            if status.path_revision != entry.revision || !status.online {
                return Err(Error::State);
            }
            return Ok(entry.message);
        }
    }
    pub fn stats(&self) -> Result<ChannelStats> {
        let mut stats = *self.stats.lock().map_err(|_| Error::State)?;
        stats.queue_capacity = self.outgoing.max_capacity();
        stats.waiting_writes = stats.queue_capacity - self.outgoing.capacity();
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

struct Pump {
    observation_id: u64,
    kind: ChannelKind,
    settings: Settings,
    flow: Arc<Flow>,
    latest: Arc<AtomicU64>,
    epoch: u64,
    replacement: Arc<StdMutex<Option<Delivery>>>,
    binding: Binding,
    peer: Peer,
    writes: mpsc::Receiver<Write>,
    delivery: mpsc::Sender<Delivery>,
    stats: Arc<StdMutex<ChannelStats>>,
    ready: Option<oneshot::Sender<Result<()>>>,
    pending: VecDeque<Pending>,
    paced: VecDeque<Vec<u8>>,
    pace: crate::application::Pace,
    quit: oneshot::Receiver<()>,
}

impl Pump {
    fn record(&self, cause: &'static str, guidance: &'static str) {
        self.peer
            .network
            .runtime
            .observe(Some(self.observation_id), cause, guidance);
    }
    fn event(&self, state: ChannelState) {
        let rt = &self.peer.network.runtime;
        match state {
            ChannelState::Reconnecting => {
                self.record("reconnecting", "Wait for a new authenticated path.")
            }
            ChannelState::Denied => self.record("denied", "Check membership and channel policy."),
            ChannelState::Unavailable => {
                self.record("unavailable", "Check peer reachability and path health.")
            }
            ChannelState::DeliveryUncertain => self.record(
                "delivery_uncertain",
                "Reconcile the operation before retrying.",
            ),
            ChannelState::Ready => self.record("ready", "Channel negotiation completed."),
            _ => {}
        }
        if rt.events.receiver_count() != 0 {
            rt.signal(NetworkEvent::Channel {
                peer: self.peer.id.text(),
                kind: self.kind,
                route: hex::encode(self.binding.route),
                state,
            });
        }
    }
    async fn acquire_peer(
        observation_id: u64,
        peer: &Peer,
        binding: &Binding,
    ) -> Result<(ChannelHandle, Exchange, u64)> {
        loop {
            let epoch = peer.network.runtime.generation();
            if peer.network.runtime.suspended.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            let status = peer.status()?;
            match status.state {
                PeerState::Incompatible => return Err(Error::Denied),
                PeerState::Online => {
                    if status
                        .negotiated
                        .and_then(|s| s.version(Protocol::Channel))
                        .is_none()
                    {
                        return Err(Error::Denied);
                    }
                    let handle =
                        peer.network
                            .channel(peer.id, binding.scope, Some(binding.route))?;
                    peer.network.runtime.observe(
                        Some(observation_id),
                        if status.relayed {
                            "relay_path"
                        } else {
                            "direct_path"
                        },
                        "Authenticated route selected during channel setup.",
                    );
                    return Ok((handle, Exchange::new(binding.route)?, epoch));
                }
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }
    async fn run(&mut self) -> Result<()> {
        self.event(ChannelState::Opening);
        let mut changes = self.peer.network.runtime.changes.subscribe();
        let deadline = tokio::time::Instant::now() + OPEN_LIMIT;
        loop {
            // A passive open can outlive multiple policy changes. Keep its
            // initial admission revocable until it has a bound channel.
            if self.ready.is_some()
                && !self.peer.network.runtime.permits(self.peer.id, self.kind)?
            {
                return Err(Error::Denied);
            }
            let window = self.peer.network.resource_budget().channel_window;
            let (mut handle, mut wire, epoch) = tokio::select! {
                _=changes.changed(), if self.ready.is_some()=>continue,
                _=&mut self.quit=>return Ok(()),
                result=Self::acquire_peer(self.observation_id,&self.peer,&self.binding)=>result?,
                _=tokio::time::sleep_until(deadline),if self.ready.is_some()&&!self.settings.passive=>return Err(Error::Unavailable),
            };
            if !self.peer.network.runtime.policy.allow_channel(
                self.peer.id,
                &self.binding.name,
                self.kind,
            ) {
                return Err(Error::Denied);
            }
            let mut driver = Driver::new(
                handle.local_id(),
                handle.peer(),
                handle.path_revision(),
                self.binding.clone(),
                window,
            );
            self.epoch = epoch;
            self.paced.clear();
            let mut scheduled = None;
            let mut passive = self.settings.passive && !self.settings.probe && self.ready.is_some();
            let mut received_seq = 0;
            let mut sent_seq = 0u64;
            let mut timer = tokio::time::interval(Duration::from_millis(50));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                let current = handle.current();
                if epoch != self.peer.network.runtime.generation() || !current? {
                    if !self.pending.is_empty()
                        || self.kind == ChannelKind::Rpc && self.ready.is_none()
                    {
                        return Err(Error::State);
                    }
                    let mut stats = self.stats.lock().map_err(|_| Error::State)?;
                    stats.ready = false;
                    stats.reconnects += 1;
                    stats.state = ChannelState::Reconnecting;
                    self.event(stats.state);

                    break;
                }
                let now = tokio::time::Instant::now().into_std();
                if !driver.ready
                    && !self.settings.passive
                    && self.ready.is_some()
                    && tokio::time::Instant::now() >= deadline
                {
                    return Err(Error::Unavailable);
                }
                if self.pending.front().is_some_and(|p| now >= p.deadline) {
                    return Err(Error::Unavailable);
                }
                if handle.take_moved()
                    && let Some(session) = &mut driver.session
                {
                    session.path_moved(now);
                    timer.reset_immediately();
                }
                // Limit work per wake so one busy channel cannot monopolize the worker.
                let mut more = false;
                let mut ack = None;
                for i in 0..16 {
                    match handle.recv_timeout(Duration::ZERO) {
                        Ok(ChannelInbound::Frame {
                            path_revision,
                            body,
                        }) => {
                            more = i == 15;
                            passive = false;
                            let was_established = wire.established();
                            let body = match wire.receive(&body, now)? {
                                Event::Ignore => continue,
                                Event::Frame(bytes) => bytes,
                                Event::Reply(reply) => {
                                    self.send_wire(&handle, &reply)?;
                                    continue;
                                }
                                Event::Established(reply) => {
                                    if was_established {
                                        ack = None;
                                        if !self.pending.is_empty()
                                            || self.kind == ChannelKind::Rpc && self.ready.is_none()
                                        {
                                            return Err(Error::State);
                                        }
                                        driver = Driver::new(
                                            handle.local_id(),
                                            handle.peer(),
                                            handle.path_revision(),
                                            self.binding.clone(),
                                            window,
                                        );
                                        self.paced.clear();
                                        scheduled = None;
                                        received_seq = 0;
                                        sent_seq = 0;

                                        let mut stats =
                                            self.stats.lock().map_err(|_| Error::State)?;
                                        stats.state = ChannelState::Reconnecting;
                                        self.event(stats.state);
                                        stats.ready = false;
                                        stats.reconnects += 1;
                                    }
                                    self.send_wire(&handle, &reply)?;
                                    continue;
                                }
                            };
                            if body.starts_with(b"LND1") {
                                if !self.kind.unreliable() {
                                    return Err(Error::Packet);
                                }
                                let d = Datagram::decode(body)?;
                                if !driver.remote_bound
                                    || (self.kind != ChannelKind::Datagram
                                        && d.sequence <= received_seq)
                                    || (d.expires_ms != 0
                                        && d.expires_ms <= self.peer.network.runtime.unix_ms()?)
                                {
                                    self.stats.lock().map_err(|_| Error::State)?.dropped += 1;
                                    continue;
                                }
                                received_seq = d.sequence;
                                self.deliver(
                                    &handle,
                                    Message {
                                        stream_id: 1,
                                        payload: d.payload.to_vec(),
                                    },
                                    d.expires_ms,
                                    None,
                                )?;
                                continue;
                            }
                            let frame = ChannelFrame::decode(body)?;
                            if frame.kind == FrameKind::Data
                                && driver.remote_bound
                                && !driver.session.as_ref().is_some_and(|s| {
                                    s.can_receive(&frame, self.delivery.capacity())
                                })
                            {
                                self.stats.lock().map_err(|_| Error::State)?.backpressure += 1;
                                continue;
                            }
                            let active = driver.ready;
                            let ChannelFrame {
                                kind,
                                channel_id,
                                ack_seq,
                                ..
                            } = frame;
                            let repairs = driver
                                .session
                                .as_ref()
                                .map_or(0, ChannelSession::fast_retransmits);
                            let mut out = match driver.input(frame, path_revision, now) {
                                Err(Error::Unavailable) if kind == FrameKind::Close => {
                                    // Only echo a validated CLOSE for this channel incarnation.
                                    // A closing pump consumes the response without echoing it.
                                    if let Some(session) = &mut driver.session
                                        && let Ok(reply) = session.close_frame()
                                    {
                                        let _ = self.send_inner(&handle, &wire, &reply);
                                    }
                                    return Err(Error::Unavailable);
                                }
                                result => result?,
                            };
                            if driver
                                .session
                                .as_ref()
                                .is_some_and(|s| s.fast_retransmits() > repairs)
                            {
                                let repaired = driver
                                    .session
                                    .as_ref()
                                    .map_or(0, |s| s.fast_retransmits() - repairs);
                                self.flow.feedback(None);
                                let mut stats = self.stats.lock().map_err(|_| Error::State)?;
                                stats.fast_retransmitted_frames += repaired;
                                stats.retransmitted_frames += repaired;
                                self.record("sack_repair","A gap was repaired before timeout. Check reordering if frequent.");
                            }
                            if self.kind.unreliable() && !out.messages.is_empty() {
                                return Err(Error::Packet);
                            }
                            // Within one bounded drain the newest cumulative/SACK
                            // supersedes earlier ACKs. Never defer the binding or
                            // a message-completion ACK past a local delivery.
                            if active && kind == FrameKind::Data && out.frames.len() == 1 {
                                if out.messages.is_empty() {
                                    ack = out.frames.pop();
                                    continue;
                                }
                                ack = None;
                            }
                            self.emit(&handle, &wire, out)?;
                            if kind == FrameKind::Ack
                                && driver
                                    .session
                                    .as_ref()
                                    .is_some_and(|s| s.channel_id() == channel_id)
                            {
                                while self.pending.front().is_some_and(|p| p.last <= ack_seq) {
                                    let p = self.pending.pop_front().ok_or(Error::State)?;
                                    self.flow.feedback(Some((
                                        p.len,
                                        driver
                                            .session
                                            .as_ref()
                                            .and_then(ChannelSession::smoothed_rtt),
                                    )));
                                    self.completed(p.len, p.done)?;
                                }
                            }
                        }
                        Ok(ChannelInbound::PathReset { .. }) => break,
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected)
                            if epoch != self.peer.network.runtime.generation() =>
                        {
                            break;
                        }
                        Err(RecvTimeoutError::Disconnected) => return Err(Error::State),
                    }
                }
                if let Some(frame) = ack {
                    self.send_inner(&handle, &wire, &frame)?;
                }
                {
                    let mut s = self.stats.lock().map_err(|_| Error::State)?;
                    if driver.ready && !s.ready {
                        self.event(ChannelState::Ready);
                    }
                    s.ready = driver.ready;
                    if s.ready {
                        s.state = ChannelState::Ready;
                    }
                    s.path_revision = driver.revision;
                    (
                        s.peer_window_bytes,
                        s.delivered_bytes_per_second,
                        s.pacing_bytes_per_second,
                    ) = self.flow.metrics()?;
                    s.pacing_queue = self.paced.len();
                    if let Some(session) = &driver.session {
                        s.smoothed_rtt_us =
                            session.smoothed_rtt().map(|rtt| rtt.as_micros() as u64);
                        s.retransmit_ms = session.retransmit_timeout().as_millis() as u64;
                        s.congestion_window = session.congestion_window().unwrap_or_default();
                        s.inflight_frames = session.inflight_count();
                        s.queued_frames = session.queued_count();
                        if let Some(rate) = session.pacing_rate() {
                            s.pacing_bytes_per_second = s.pacing_bytes_per_second.min(rate as u32);
                        }
                    }
                }
                if driver.ready && self.ready.is_some() {
                    if !self.peer.network.runtime.permits(self.peer.id, self.kind)?
                        || !self.peer.network.runtime.policy.allow_channel(
                            self.peer.id,
                            &self.binding.name,
                            self.kind,
                        )
                    {
                        return Err(Error::Denied);
                    }
                    if let Some(ready) = self.ready.take() {
                        let _ = ready.send(Ok(()));
                    }
                }
                if more {
                    handle.signal.notify_one();
                    tokio::task::yield_now().await;
                }
                if scheduled.is_none()
                    && let Some(frame) = self.paced.front()
                {
                    scheduled = Some(self.schedule(&driver, frame.len())?);
                }
                let at = scheduled.unwrap_or_else(tokio::time::Instant::now);
                tokio::select! {
                    biased;
                    _ = &mut self.quit => {
                        if let Some(session) = &mut driver.session
                            && let Ok(frame) = session.close_frame()
                        {
                            let sent = self.send_inner(&handle, &wire, &frame);
                            // A local socket flush alone cannot prevent a disconnect
                            // overtaking the final ACK in the peer's worker queue.
                            if sent.is_ok() && driver.ready && self.peer.network.last_handle() {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    Self::await_close(&mut handle, &mut wire, session.channel_id())
                                ).await;
                            }
                        }
                        let drain = handle.drain_relay();
                        drop(handle);
                        if let Some(drain) = drain {
                            let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
                        }
                        return Ok(());
                    }
                    _=changes.changed(), if self.ready.is_some() => {
                        if !self.peer.network.runtime.permits(self.peer.id, self.kind)? {
                            return Err(Error::Denied);
                        }
                    }
                    _=timer.tick()=>{
                        if passive{continue}
                        if let Some(hello)=wire.poll_binding(tokio::time::Instant::now().into_std(),driver.ready){self.send_wire(&handle,&hello)?;}
                        if !wire.established(){continue}
                        if !self.paced.is_empty(){continue}
                        let before=driver.retries;
                        let out=driver.tick(tokio::time::Instant::now().into_std())?;
                        if driver.retries>before && driver.ready{self.flow.feedback(None);self.record("retransmit_timeout","Inspect loss and delay on the current path.");}
                        self.stats.lock().map_err(|_|Error::State)?.retransmitted_frames+=driver.retries-before;
                        self.emit(&handle,&wire,out)?;
                    }
                    _=async{if at>tokio::time::Instant::now(){tokio::time::sleep_until(at).await}},if scheduled.is_some()=>{
                        // Amortize pump bookkeeping over a bounded burst. Each frame
                        // still reserves its own pace slot and checks the live path.
                        for _ in 0..BURST {
                            let frame=self.paced.pop_front().ok_or(Error::State)?;
                            scheduled=None;
                            let seq=u32::from_be_bytes(frame[16..20].try_into().map_err(|_|Error::Packet)?);
                            if driver.session.as_mut().ok_or(Error::State)?.mark_transmitted(seq,tokio::time::Instant::now().into_std()){
                                self.send_inner(&handle,&wire,&frame)?;
                            }
                            let Some(next)=self.paced.front() else {break};
                            let due=self.schedule(&driver,next.len())?;
                            scheduled=Some(due);
                            if due>tokio::time::Instant::now(){break}
                        }
                        if scheduled.is_some(){tokio::task::yield_now().await;}
                    }
                    write=self.writes.recv(), if driver.ready && self.pending.len()<self.writes.max_capacity()=>{
                        let Some(write)=write else{return Ok(())};
                        self.write(&handle,&wire,&mut driver,&mut sent_seq,write)?;
                    }
                    _=handle.signal.notified()=>{}
                }
            }
        }
    }

    // During final teardown process no further data and never infer a
    // delivery receipt from CLOSE. A missing response is bounded by the caller.
    async fn await_close(handle: &mut ChannelHandle, wire: &mut Exchange, id: u32) {
        loop {
            for _ in 0..16 {
                match handle.recv_timeout(Duration::ZERO) {
                    Ok(ChannelInbound::Frame {
                        body,
                        path_revision,
                    }) if path_revision == handle.path_revision() => {
                        let now = tokio::time::Instant::now().into_std();
                        if let Ok(Event::Frame(bytes)) = wire.receive(&body, now)
                            && let Ok(frame) = ChannelFrame::decode(bytes)
                            && frame.channel_id == id
                            && frame.kind == FrameKind::Close
                        {
                            return;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        handle.signal.notified().await;
                        break;
                    }
                    _ => return,
                }
            }
            tokio::task::yield_now().await;
        }
    }

    fn write(
        &mut self,
        handle: &ChannelHandle,
        wire: &Exchange,
        driver: &mut Driver,
        sent_seq: &mut u64,
        write: Write,
    ) -> Result<()> {
        if write.withdraw && write.done.is_closed() {
            return Ok(());
        }
        if self.kind == ChannelKind::Latest && self.latest.load(Ordering::Acquire) != write.ticket {
            let _ = write.done.send(Err(Error::Superseded));
            return Ok(());
        }
        if write.expires != 0 && write.expires <= self.peer.network.runtime.unix_ms()? {
            let _ = write.done.send(Err(Error::Expired));
            return Ok(());
        }
        if write
            .state
            .compare_exchange(WAITING, SUBMITTED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        let len = write.message.payload.len() as u64;
        if self.kind.unreliable() {
            *sent_seq = sent_seq.checked_add(1).ok_or(Error::State)?;
            let body = Datagram {
                sequence: *sent_seq,
                expires_ms: write.expires,
                payload: &write.message.payload,
            }
            .encode()?;
            match handle.send_frame(&wire.frame(&body)?) {
                Ok(()) => self.completed(len, write.done)?,
                Err(e) => {
                    self.stats.lock().map_err(|_| Error::State)?.dropped += 1;
                    let _ = write.done.send(Err(e));
                }
            }
        } else {
            let now = tokio::time::Instant::now().into_std();
            let out = driver.send(&write.message, now)?;
            let last = driver.session.as_ref().ok_or(Error::State)?.last_sequence();
            self.pending.push_back(Pending {
                last,
                len,
                deadline: now + OPEN_LIMIT,
                done: write.done,
                _permit: write.permit,
            });
            self.emit(handle, wire, out)?;
        }

        Ok(())
    }

    fn completed(&self, len: u64, done: oneshot::Sender<Result<()>>) -> Result<()> {
        let mut stats = self.stats.lock().map_err(|_| Error::State)?;
        stats.sent += 1;
        stats.bytes_sent += len;
        let _ = done.send(Ok(()));
        Ok(())
    }
    fn deliver(
        &self,
        handle: &ChannelHandle,
        message: Message,
        expires: u64,
        permit: Option<mpsc::Permit<'_, Delivery>>,
    ) -> Result<()> {
        let mut stats = self.stats.lock().map_err(|_| Error::State)?;
        let len = message.payload.len() as u64;
        let item = Delivery {
            epoch: self.epoch,
            expires,
            revision: handle.path_revision(),
            generation: stats.reconnects,
            message,
        };
        if let Some(slot) = permit {
            slot.send(item);
            stats.unread_messages += 1;
        } else if self.kind == ChannelKind::Latest && stats.unread_messages > 0 {
            *self.replacement.lock().map_err(|_| Error::State)? = Some(item);
            stats.dropped += 1;
        } else if self.delivery.try_send(item).is_ok() {
            stats.unread_messages += 1;
        } else if self.kind.unreliable() {
            stats.dropped += 1;
            return Ok(());
        } else {
            return Err(Error::Capacity);
        }
        stats.bytes_received += len;
        stats.received += 1;
        Ok(())
    }
    // The peer's rate limit and this channel's congestion window both apply.
    fn schedule(&mut self, driver: &Driver, bytes: usize) -> Result<tokio::time::Instant> {
        let at = self.flow.schedule(bytes)?;
        let rate = driver
            .session
            .as_ref()
            .and_then(ChannelSession::pacing_rate);
        Ok(rate.map_or(at, |rate| {
            at.max(self.pace.reserve(tokio::time::Instant::now(), bytes, rate))
        }))
    }
    fn emit(&mut self, handle: &ChannelHandle, wire: &Exchange, out: Output) -> Result<()> {
        // Reserve capacity before acknowledging. Enqueue the completion
        // ACK before waking a reader that might immediately shut down.
        let reserved = if out.messages.is_empty() {
            None
        } else {
            Some(
                self.delivery
                    .try_reserve_many(out.messages.len())
                    .map_err(|_| Error::Capacity)?,
            )
        };
        for frame in out.frames {
            if frame.get(5) == Some(&(FrameKind::Data as u8)) && self.ready.is_none() {
                self.paced.push_back(frame);
            } else {
                self.send_inner(handle, wire, &frame)?;
            }
        }
        if let Some(permits) = reserved {
            for (slot, msg) in permits.zip(out.messages) {
                self.deliver(handle, msg, 0, Some(slot))?;
            }
        }
        Ok(())
    }

    fn send_inner(&self, handle: &ChannelHandle, wire: &Exchange, frame: &[u8]) -> Result<()> {
        let priority =
            (frame.get(5) == Some(&(FrameKind::Data as u8))).then_some(self.settings.priority);
        self.send_class(handle, &wire.frame(frame)?, priority)
    }
    fn send_wire(&self, handle: &ChannelHandle, bytes: &[u8]) -> Result<()> {
        self.send_class(handle, bytes, None)
    }
    fn send_class(
        &self,
        handle: &ChannelHandle,
        bytes: &[u8],
        priority: Option<crate::Priority>,
    ) -> Result<()> {
        match handle.send_prioritized(bytes, priority) {
            Ok(()) => {}
            // A full datagram queue is loss. LNC1 still owns the unacknowledged frame.
            Err(Error::Capacity | Error::Unavailable | Error::NoRoute) => {
                self.stats.lock().map_err(|_| Error::State)?.backpressure += 1;
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binding_rejects_equal_scope_with_a_different_name() -> Result<()> {
        let (a, b) = (Id::from_bytes([1; 8]), Id::from_bytes([2; 8]));
        let now = Instant::now();
        let first = Binding::new(0, "0", None)?;
        let second = Binding::new(0, "20", None)?;
        assert_eq!(first.scope, second.scope);
        assert_ne!(first.route, second.route);
        let mut sender = Driver::new(a, b, 1, first, 64);
        let mut receiver = Driver::new(b, a, 1, second, 64);
        let open = sender.tick(now)?.frames.remove(0);
        let reply = receiver.input(ChannelFrame::decode(&open)?, 1, now)?;
        let binding = sender
            .input(ChannelFrame::decode(&reply.frames[0])?, 1, now)?
            .frames
            .remove(0);
        assert!(matches!(
            receiver.input(ChannelFrame::decode(&binding)?, 1, now),
            Err(Error::Denied)
        ));
        assert!(!receiver.ready);
        Ok(())
    }
}

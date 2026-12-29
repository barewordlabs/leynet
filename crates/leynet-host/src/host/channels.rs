//! Outbound WebSocket data-channel manager (`LNR1` `KIND_DATA`).
//!
//! Only the first hop travels through a meeting point. Every record is
//! authenticated end-to-end by Noise (`LNM1`). No application command is
//! retried on disconnect. Reconnects fence stale operations on affected
//! routes while leaving authenticated independent direct sessions intact.

use super::pacer::RelayPacer;
use super::rooms::{Rooms, Stage};
use super::{HostConfig, HostPolicy, MeetingRefusal};
use crate::network::Network;
use futures_util::StreamExt;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use std::time::{Duration, Instant};
use tokio::sync::{mpsc as queue, watch};
use tungstenite::Message;
use zeroize::Zeroizing;

use leynet_core::identity::{Id, KeyHandle};
use leynet_core::mesh::{Contact, Mesh, contact_id, packet_addressed_to, packet_destination};
use leynet_core::pass::MeetingPass;
use leynet_core::{Error, Result};

use crate::Fence;
use crate::meeting::{Entry, QUESTION, data};
use crate::platform::LocalIpProvider;

pub(super) struct Channels {
    pub(super) fence: Fence,
    pub(super) network: Network,
    policy: HostPolicy,
    pub(super) relay_tx: Arc<AtomicU64>,
    pub(super) scope_closed: Arc<AtomicBool>,
    pub(super) tx: queue::Sender<Event>,
    pub(super) stun: Option<String>,
    pub(super) port_mapping: bool,
    pub(super) local_ip_provider: Arc<dyn LocalIpProvider>,
    pub(super) switch_marker: SocketAddr,
    app_domain: [u8; 8],
    meeting: String,
    fallback: Option<String>,
    pass: Option<MeetingPass>,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) direct_task: Option<tokio::task::JoinHandle<()>>,
    /// Wakes the direct task to notice `stop`.
    pub(super) stopped: Arc<tokio::sync::Notify>,
    /// Tells every leg that this device has another address.
    pub(super) moved: watch::Sender<()>,
    #[cfg(test)]
    pub(super) router: Option<std::net::SocketAddrV4>,
    outgoing: BTreeMap<Id, Channel>,
    // Legs to other members while the owner relay is away.
    rooms: Rooms<Channel>,
    crowd: Arc<Crowd>,
    relay_budget: u32,
}

// Packets waiting for one relay leg. About 90 ms at the default relay budget.
const LEG: usize = 256;

/// What the legs of one device learn about the room at their meeting point.
#[derive(Default)]
struct Crowd {
    /// It has refused a connection since the last look.
    refused: AtomicBool,
    /// Has the leg to the owner ask for one more connection.
    check: tokio::sync::Notify,
    /// When the last of the refused legs tries again.
    turn: std::sync::Mutex<Option<tokio::time::Instant>>,
    /// Why it lets a leg to the owner, or to a member of this owner, not in.
    pass: std::sync::Mutex<Option<MeetingRefusal>>,
}

impl Crowd {
    /// What this leg has learned about the pass from an attempt to get in.
    fn note(&self, result: std::result::Result<(), &Error>) {
        // Whoever held this only copied a value.
        let mut pass = self.pass.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(()) => *pass = None,
            Err(Error::PassMissing) => *pass = Some(MeetingRefusal::PassMissing),
            Err(Error::PassRefused) => *pass = Some(MeetingRefusal::PassRefused),
            Err(_) => {}
        }
    }

    /// How long a refused leg waits before it tries again. An owner has a leg for
    /// each member, and a meeting point also limits how often one address calls.
    /// So all of them together try twice a second at most.
    fn wait(&self, least: Duration) -> Duration {
        let now = tokio::time::Instant::now();
        let Ok(mut turn) = self.turn.lock() else {
            return least;
        };
        let next = turn.map_or(now, |last| last + Duration::from_millis(500));
        let next = next.max(now + least);
        *turn = Some(next);
        next - now
    }
}

pub(super) enum Traffic {
    Control,
    Protocol,
    Scope(crate::Priority),
    Ip(u64),
}

impl Traffic {
    // Preserve a single FIFO so drain markers, close frames and session
    // counters cannot overtake data. Reserve slots before saturation.
    fn reserve(&self) -> usize {
        match self {
            Self::Control => 0,
            Self::Protocol => 8,
            Self::Scope(crate::Priority::Interactive) => 16,
            Self::Scope(crate::Priority::Normal) | Self::Ip(_) => 48,
            Self::Scope(crate::Priority::Background) => 80,
        }
    }
    fn enqueue(
        self,
        queue: &queue::Sender<Outgoing>,
        packet: impl FnOnce() -> bytes::Bytes,
    ) -> Result<()> {
        let permit = queue.try_reserve().map_err(|_| Error::Capacity)?;
        if queue.capacity() < self.reserve() {
            return Err(Error::Capacity);
        }
        permit.send(Outgoing::Data(packet(), self));
        Ok(())
    }
    fn permitted(&self, policy: HostPolicy, closed: &AtomicBool) -> bool {
        match self {
            Self::Control => true,
            Self::Scope(_) | Self::Protocol => !closed.load(Ordering::Acquire),
            Self::Ip(_) => policy.permits_ip(false),
        }
    }
}

enum Outgoing {
    Data(bytes::Bytes, Traffic),
    Drain(tokio::sync::oneshot::Sender<()>),
}

struct Channel {
    send: queue::Sender<Outgoing>,
    online: Arc<AtomicBool>,
    waiting: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Channel {
    fn stage(&self) -> Stage {
        if self.online.load(Ordering::Acquire) {
            Stage::Paired
        } else if self.waiting.load(Ordering::Acquire) {
            Stage::Waiting
        } else {
            Stage::Opening
        }
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Leg {
    local: Id,
    peer: Id,
    // A pinned first hop fences its path on every reconnect. A member room
    // only replaces the relay under a pair that keeps its own session.
    fenced: bool,
    online: Arc<AtomicBool>,
    /// At a meeting point, where the peer may still be missing.
    waiting: Arc<AtomicBool>,
    crowd: Arc<Crowd>,
    fence: Fence,
    entry: Entry,
    /// The meeting point, or its backup, did not let it in because of a pass.
    turned_away: AtomicBool,
    policy: HostPolicy,
    scope_closed: Arc<AtomicBool>,
    relay_tx: Arc<AtomicU64>,
    to_host: queue::Sender<Event>,
    receive: queue::Receiver<Outgoing>,
    relay_budget: u32,
}

/// How long a leg waits on the primary relay before it also tries the backup.
const PRIMARY_ONLY: Duration = Duration::from_secs(6);
/// For so long, a refused leg tries again quickly. Room is often made at once.
const EAGER: Duration = Duration::from_secs(30);

/// How long to stay away without a valid pass. Nobody gets one in a moment.
const LATER: Duration = Duration::from_secs(60);

/// A leg looks after its connection this often. The limits below count these looks
/// and not the time, so that a process that was stopped hears what has arrived.
const LOOK: Duration = Duration::from_millis(500);
/// After 10 s without a sound, ask the switch for one. After 5 more, the
/// connection is dead, as it is for the switch.
const QUIET: u32 = 20;
const DEAD: u32 = QUIET + 10;
/// An answer over a new network takes about 3 s at most.
const MOVED: u32 = 7;
/// What to read at most from a connection that has just broken.
const LAST: (usize, Duration) = (1024, Duration::from_secs(1));

impl Leg {
    fn valid(&self) -> bool {
        self.fence.valid() && self.entry.network.valid() && !self.receive.is_closed()
    }

    // Reset is a fence, never a droppable datagram. Avoid blocking a shared executor.
    async fn reset(&self) -> Result<()> {
        if !self.valid() {
            return Err(Error::State);
        }
        let event = if self.fenced {
            Event::Reset(self.peer)
        } else if self.online.load(Ordering::Acquire) {
            Event::Paired(self.peer)
        } else {
            return Ok(());
        };
        self.to_host
            .send(event)
            .await
            .map_err(|_| Error::Unavailable)
    }

    /// Carries packets until the connection ends.
    async fn pump(
        &mut self,
        mut wire: data::Socket,
        moved: &mut watch::Receiver<()>,
    ) -> Result<()> {
        if !self.valid() {
            return Err(Error::State);
        }
        while self.receive.try_recv().is_ok() {}
        self.online.store(true, Ordering::Release);
        let result = self.relay(&mut wire, moved).await;
        self.online.store(false, Ordering::Release);
        if wire.get_ref().broken() {
            let _ = tokio::time::timeout(LAST.1, self.rest(&mut wire)).await;
        }
        result
    }

    /// Hands over what arrived before a write failed. The last packets of a peer
    /// matter most, because it does not repeat its goodbye. So these wait while the
    /// host is busy.
    async fn rest(&self, wire: &mut data::Socket) {
        for _ in 0..LAST.0 {
            match wire.next().await {
                Some(Ok(Message::Binary(bytes))) if bytes[..] == QUESTION => {}
                Some(Ok(Message::Binary(bytes)))
                    if self.valid() && packet_addressed_to(self.peer, self.local, &bytes) =>
                {
                    if self.to_host.send(Event::Packet(bytes)).await.is_err() {
                        return;
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return,
            }
        }
    }

    async fn relay(
        &mut self,
        wire: &mut data::Socket,
        moved: &mut watch::Receiver<()>,
    ) -> Result<()> {
        self.reset().await?;
        let mut last = Instant::now();
        let mut pacer = RelayPacer::new(self.relay_budget, tokio::time::Instant::now());
        let mut silent = 0;
        let mut quiet = 0;
        // Only the answer to this ping proves that the new network works.
        let mut proof: Option<(u32, [u8; 8])> = None;
        let mut timer = tokio::time::interval(LOOK);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while self.valid() && last.elapsed() < Duration::from_secs(48) {
            tokio::select! {
                _=timer.tick()=>{
                    // Without an answer for 15 s, the switch gives up a leg, too.
                    silent=if pacer.next().is_none(){silent+1}else{0};
                    quiet+=1;
                    if let Some((looks,_))=&mut proof {*looks+=1;}
                    if silent>30||quiet>=DEAD||proof.is_some_and(|(looks,_)|looks>=MOVED){
                        return Err(Error::Unavailable);
                    }
                    if quiet==QUIET{Self::ask(wire,&mut pacer).await?;}
                }
                Ok(())=moved.changed()=>proof=Some((0,Self::ask(wire,&mut pacer).await?)),
                packet=async {pacer.ready().await;self.receive.recv().await}=>{
                    let (packet,traffic)=match packet {
                        Some(Outgoing::Data(bytes,traffic))=>(bytes,traffic),
                        Some(Outgoing::Drain(done))=>{let _=done.send(()); continue;}
                        None=>break,
                    };
                    if !self.valid(){break;}
                    if !traffic.permitted(self.policy,&self.scope_closed){continue;}
                    let bytes=packet.len();
                    data::send(wire,Message::Binary(packet)).await?;
                    let now=tokio::time::Instant::now();
                    pacer.charge(now,bytes);
                    if let Traffic::Ip(bytes)=traffic {self.relay_tx.fetch_add(bytes,Ordering::Relaxed);}
                    if let Some(ping)=pacer.ping(now){
                        data::send(wire,Message::Ping(bytes::Bytes::copy_from_slice(&ping))).await?;
                    }
                }
                msg=wire.next()=>{
                    if !self.valid(){break;}
                    quiet=0;
                    match msg {
                        // Another connection has registered as this device. Without an
                        // answer, the switch takes this one for dead.
                        Some(Ok(Message::Binary(bytes))) if bytes[..]==QUESTION=>{
                            data::send(wire,Message::Binary(bytes)).await?;
                            pacer.charge(tokio::time::Instant::now(),QUESTION.len());
                        }
                        Some(Ok(Message::Binary(bytes)))=>{
                            if !packet_addressed_to(self.peer,self.local,&bytes){return Err(Error::Denied);}
                            last=Instant::now();
                            let _=self.to_host.try_send(Event::Packet(bytes));
                        }
                        Some(Ok(Message::Ping(_)))=>{
                            data::flush(wire).await?;
                            pacer.charge(tokio::time::Instant::now(),0);
                        }
                        Some(Ok(Message::Pong(content)))=>{
                            pacer.pong(tokio::time::Instant::now(),&content);
                            proof=proof.filter(|(_,ping)|content[..]<ping[..]);
                        }
                        _=>return Err(Error::Unavailable),
                    }
                }
            }
        }
        Ok(())
    }

    /// Sends a ping, whether it is time for one or not.
    async fn ask(wire: &mut data::Socket, pacer: &mut RelayPacer) -> Result<[u8; 8]> {
        let ping = pacer.ask(tokio::time::Instant::now());
        data::send(wire, Message::Ping(bytes::Bytes::copy_from_slice(&ping))).await?;
        Ok(ping)
    }

    /// Registers at one meeting point and waits there for the peer.
    async fn open(
        &self,
        endpoint: &str,
        domain: [u8; 8],
        label: &[u8; 32],
    ) -> Result<data::Socket> {
        let offerer = self.local < self.peer;
        let endpoint = endpoint.to_owned();
        let result = async {
            let mut socket = data::register(endpoint, domain, offerer, label, &self.entry).await?;
            self.waiting.store(true, Ordering::Release);
            data::matched(&mut socket, &self.entry.network).await?;
            Ok(socket)
        }
        .await;
        if let Err(Error::Capacity) = result {
            self.crowd.refused.store(true, Ordering::Release);
        }
        if result.as_ref().is_err_and(data::needs_pass) {
            self.turned_away.store(true, Ordering::Release);
        }
        // Two members can lack a pass while each of them reaches the owner.
        if self.fenced {
            self.crowd.note(result.as_ref().map(|_| ()));
        }
        result
    }

    /// Meet on the primary relay whenever both sides can reach it. Each side
    /// starts there and adds the backup only once the primary has failed or
    /// stayed empty for a while. A side that returns therefore finds one that
    /// kept waiting on the primary, and never lands on the backup by chance.
    async fn connect(
        &self,
        primary: &str,
        backup: Option<&str>,
        domain: [u8; 8],
        label: &[u8; 32],
    ) -> Result<data::Socket> {
        let first = self.open(primary, domain, label);
        let Some(backup) = backup else {
            return first.await;
        };
        tokio::pin!(first);
        match tokio::time::timeout(PRIMARY_ONLY, &mut first).await {
            Ok(Ok(socket)) => return Ok(socket),
            Ok(Err(_)) if !self.valid() => return Err(Error::State),
            Ok(Err(_)) => return self.open(backup, domain, label).await,
            Err(_) => {}
        }
        let second = self.open(backup, domain, label);
        tokio::pin!(second);
        tokio::select! {
            biased;
            result = &mut first => match result {
                // Nobody came in time. Start over instead of leaving only the
                // backup open while the primary works.
                Ok(_) | Err(Error::CodeExpired) => result,
                Err(_) => second.await,
            },
            result = &mut second => match result {
                Ok(socket) => Ok(socket),
                Err(_) => first.await,
            }
        }
    }

    /// Like [`Self::connect`]. While a member waits for its owner, it can ask
    /// whether the meeting point has room for one more. It then registers again
    /// and only gives up its first connection for the second, so that it never
    /// loses its own place.
    async fn meet(
        &self,
        primary: &str,
        backup: Option<&str>,
        domain: [u8; 8],
        label: &[u8; 32],
    ) -> Result<data::Socket> {
        let mut current = Box::pin(self.connect(primary, backup, domain, label));
        loop {
            tokio::select! {
                result = &mut current => return result,
                () = self.crowd.check.notified(), if self.fenced => {}
            }
            let mut next = Box::pin(self.connect(primary, backup, domain, label));
            tokio::select! {
                result = &mut current => match result {
                    Ok(socket) => return Ok(socket),
                    // The meeting point has replaced it with the next one.
                    Err(_) => current = next,
                },
                // If this one is refused, the first one goes on waiting.
                result = &mut next => if result.is_ok() {
                    return result;
                },
            }
        }
    }

    async fn run(
        mut self,
        endpoint: String,
        fallback: Option<String>,
        domain: [u8; 8],
        label: Zeroizing<[u8; 32]>,
        mut moved: watch::Receiver<()>,
    ) {
        let mut delay = 1u32;
        // Since when the meeting point has refused this leg.
        let mut refused: Option<Instant> = None;
        while self.valid() {
            let start = Instant::now();
            self.turned_away.store(false, Ordering::Release);
            let socket = tokio::select! {
                socket = self.meet(&endpoint, fallback.as_deref(), domain, &label) => socket,
                // This may wait for long on a network that is gone.
                Ok(()) = moved.changed() => {
                    self.waiting.store(false, Ordering::Release);
                    delay = 1;
                    continue;
                }
            };
            let full = matches!(socket, Err(Error::Capacity));
            let paired = socket.is_ok();
            if let Ok(socket) = socket {
                let _ = self.pump(socket, &mut moved).await;
            }
            self.waiting.store(false, Ordering::Release);
            if paired && self.reset().await.is_err() {
                return;
            }
            // Whoever opened a member room decides when to try again.
            if full && !self.fenced {
                return;
            }
            if paired || start.elapsed() > Duration::from_secs(10) {
                delay = 1;
            }
            while self.receive.try_recv().is_ok() {}
            refused = full.then(|| refused.unwrap_or(start));
            let eager = refused.is_some_and(|since| since.elapsed() < EAGER);
            let step = if eager { 1 } else { delay };
            let spread = crate::random::<1>().map_or(0, |b| u32::from(b[0]) % (step * 4 + 1));
            let mut pause = Duration::from_millis(u64::from(step * 10 + spread) * 100);
            if !paired && self.turned_away.load(Ordering::Acquire) {
                pause = LATER + pause;
            }
            if full {
                pause = self.crowd.wait(pause);
            }
            delay = (delay * 2).min(8);
            tokio::select! {
                () = tokio::time::sleep(pause) => {}
                Ok(()) = moved.changed() => delay = 1,
            }
        }
    }
}

/// Each writer owns a small ring of blocks. Queued packets keep immutable
/// views alive. Reuse only a block with room or one whose views have drained.
#[derive(Default)]
pub(super) struct PacketBlocks<const BLOCK: usize> {
    slabs: [bytes::BytesMut; 4],
    current: usize,
}
pub(super) type Arrivals = PacketBlocks<{ 32 * 1024 }>;
pub(super) type Departures = PacketBlocks<{ 8 * 1024 }>;

impl<const BLOCK: usize> PacketBlocks<BLOCK> {
    pub(super) fn keep(&mut self, packet: &[u8]) -> bytes::Bytes {
        if self.slabs[self.current].capacity() < packet.len() {
            let count = self.slabs.len();
            let next = (self.current + 1) % count;
            // Try every drained slab before replacing one. Never wait on the
            // socket task or overwrite bytes that are still in its FIFO.
            self.current = (0..count)
                .map(|i| (next + i) % count)
                .find(|&i| self.slabs[i].try_reclaim(packet.len()))
                .unwrap_or_else(|| {
                    self.slabs[next].reserve(BLOCK.max(packet.len()));
                    next
                });
        }
        let slab = &mut self.slabs[self.current];
        slab.extend_from_slice(packet);
        slab.split().freeze()
    }
}

pub(super) enum Event {
    Reset(Id),
    /// A member room opened under a session that keeps its state.
    Paired(Id),
    Direct(SocketAddr, bytes::Bytes),
    /// IPv4 hints, then this device's global IPv6 UDP address.
    Addresses([u8; 12], Option<(std::net::Ipv6Addr, u16)>),
    Packet(bytes::Bytes),
}

pub(super) type Inbox = queue::Receiver<Event>;

impl Channels {
    pub fn start(
        id: &KeyHandle,
        contacts: &[Contact],
        meeting: &str,
        config: &HostConfig,
        fence: Fence,
    ) -> Result<(Self, Inbox)> {
        config.validate_meeting(meeting)?;
        // Shared by every leg and the direct socket. An overflow is packet loss.
        let (tx, rx) = queue::channel(1024);
        let mut channels = Self {
            fence,
            stop: Arc::new(AtomicBool::new(false)),
            direct_task: None,
            stopped: Default::default(),
            moved: watch::Sender::new(()),
            #[cfg(test)]
            router: None,
            outgoing: BTreeMap::new(),
            rooms: Rooms::new(id.id),
            crowd: Default::default(),
            relay_budget: config.relay_bytes_per_second,
            tx,
            meeting: meeting.to_owned(),
            fallback: config.relay_fallback.clone(),
            app_domain: config.app_domain,
            switch_marker: config.port_plan.switch_marker(),
            stun: super::reflector(config.stun.as_deref(), meeting),
            port_mapping: config.port_mapping,
            local_ip_provider: config.local_ip_provider.clone(),
            network: Network(config.network.clone()),
            pass: config.meeting_pass.clone(),
            policy: config.policy,
            relay_tx: Arc::new(AtomicU64::new(0)),
            scope_closed: Arc::new(AtomicBool::new(false)),
        };
        channels.update(id, contacts)?;
        Ok((channels, rx))
    }

    // Stage new legs before replacing anything. Dropping an uncommitted
    // channel stops only its own task. Existing connections never resubscribe.
    pub fn update(&mut self, id: &KeyHandle, contacts: &[Contact]) -> Result<()> {
        let mut added = BTreeMap::new();
        let mut keep = std::collections::BTreeSet::new();
        let runtime = data::runtime()?;
        for contact in contacts {
            let peer = contact_id(contact).ok_or(Error::Configuration)?;
            if !keep.insert(peer) {
                return Err(Error::Configuration);
            }
            if self.outgoing.contains_key(&peer) {
                continue;
            }
            let label = Zeroizing::new(id.channel_room(&contact.card, self.app_domain)?);
            added.insert(peer, self.leg(id.id, peer, label, true, runtime));
        }
        self.outgoing.retain(|peer, _| keep.contains(peer));
        self.outgoing.append(&mut added);
        Ok(())
    }

    fn leg(
        &self,
        local: Id,
        peer: Id,
        label: Zeroizing<[u8; 32]>,
        fenced: bool,
        runtime: &tokio::runtime::Runtime,
    ) -> Channel {
        let (send, receive) = queue::channel(LEG);
        let online = Arc::new(AtomicBool::new(false));
        let waiting = Arc::new(AtomicBool::new(false));
        let leg = Leg {
            local,
            peer,
            fenced,
            online: online.clone(),
            waiting: waiting.clone(),
            crowd: self.crowd.clone(),
            receive,
            relay_budget: self.relay_budget,
            fence: self.fence.clone(),
            entry: Entry {
                network: self.network.clone(),
                pass: self.pass.clone(),
            },
            turned_away: AtomicBool::new(false),
            policy: self.policy,
            scope_closed: self.scope_closed.clone(),
            relay_tx: self.relay_tx.clone(),
            to_host: self.tx.clone(),
        };
        let task = runtime.spawn(leg.run(
            self.meeting.clone(),
            self.fallback.clone(),
            self.app_domain,
            label,
            self.moved.subscribe(),
        ));
        Channel {
            send,
            online,
            waiting,
            task,
        }
    }

    /// Hold rooms for the members that the mesh wants to meet, as far as the
    /// meeting point has room for them. Those that are `used` come first. Leave
    /// the others, at once when the directory no longer contains them.
    pub fn meet(&mut self, node: &Mesh, now: Instant, used: impl Fn(Id) -> bool) -> Result<()> {
        let mut wanted = node.meeting_peers(now);
        wanted.retain(|peer| {
            self.policy == HostPolicy::Standard && !self.outgoing.contains_key(peer)
        });
        let refused = self.crowd.refused.swap(false, Ordering::AcqRel);
        if wanted.is_empty() && !refused && self.rooms.idle() {
            return Ok(());
        }
        let runtime = data::runtime()?;
        let mut rooms = std::mem::replace(&mut self.rooms, Rooms::new(node.id()));
        rooms.keep(|peer| node.peer_path_revision(peer).is_some());
        let check = rooms.update(now, &wanted, refused, Channel::stage, used, |peer| {
            let label = node.meeting_room(peer).ok()?;
            Some(self.leg(node.id(), peer, label, false, runtime))
        });
        self.rooms = rooms;
        if check {
            self.crowd.check.notify_one();
        }
        Ok(())
    }

    pub(super) fn refusal(&self) -> Option<MeetingRefusal> {
        *self.crowd.pass.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn channel(&self, id: Id) -> Option<&Channel> {
        self.outgoing.get(&id).or_else(|| self.rooms.get(id))
    }

    // Each WebSocket send finishes its flush before the next queue item.
    // A reconnect discards pending markers along with the old traffic.
    async fn flush(queue: queue::Sender<Outgoing>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if queue.send(Outgoing::Drain(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    pub(super) fn drain_leg(
        &self,
        id: Id,
    ) -> Option<impl Future<Output = ()> + Send + 'static + use<>> {
        let leg = self.channel(id)?;
        leg.online
            .load(Ordering::Acquire)
            .then(|| Self::flush(leg.send.clone()))
    }

    pub(super) fn drain(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        let queues = futures_util::future::join_all(
            self.outgoing
                .values()
                .chain(self.rooms.legs())
                .filter(|leg| leg.online.load(Ordering::Acquire))
                .map(|leg| Self::flush(leg.send.clone())),
        );
        async move {
            queues.await;
        }
    }

    pub(super) fn send(
        &self,
        bytes: std::borrow::Cow<'_, [u8]>,
        traffic: Traffic,
        blocks: &mut Departures,
    ) -> Result<()> {
        if !traffic.permitted(self.policy, &self.scope_closed) {
            return Err(Error::Denied);
        }
        let id = packet_destination(&bytes)?;
        // The peer's room may still be opening. That is loss, not a refusal.
        let channel = self.channel(id).ok_or(Error::NoRoute)?;
        if !channel.online.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        traffic.enqueue(&channel.send, || match bytes {
            std::borrow::Cow::Borrowed(packet) => blocks.keep(packet),
            std::borrow::Cow::Owned(packet) => packet.into(),
        })
    }
}

impl Channels {
    /// Stop using the direct socket. The task ends by itself, after it has asked
    /// the router to close the port that it opened.
    pub(super) fn end_direct(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        self.stop.store(true, Ordering::Release);
        self.stopped.notify_one();
        self.direct_task.take()
    }
}

impl Drop for Channels {
    fn drop(&mut self) {
        self.end_direct();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::SinkExt;

    #[test]
    fn packet_views_survive_rotation_and_drained_blocks_are_reused() {
        let mut blocks = PacketBlocks::<64>::default();
        let held: Vec<_> = (0..8).map(|n| blocks.keep(&[n; 64])).collect();
        let reusable = held.last().unwrap().as_ptr();
        for (n, view) in held.into_iter().enumerate() {
            assert_eq!(view[..], [n as u8; 64]);
        }
        for _ in 0..3 {
            drop(blocks.keep(&[0; 64]));
        }
        assert_eq!(blocks.keep(&[2; 64]).as_ptr(), reusable);
        assert_eq!(blocks.keep(&[3; 65])[..], [3; 65]);
    }

    #[test]
    fn continuity_relay_reserves_control_and_ack_slots_without_reordering() -> Result<()> {
        use crate::Priority::*;
        let (tx, mut rx) = queue::channel(LEG);
        let mut sent = 0;
        for (class, limit) in [
            (Some(Background), LEG - 80),
            (Some(Normal), LEG - 48),
            (Some(Interactive), LEG - 16),
            (None, LEG - 8),
        ] {
            let traffic = || class.map_or(Traffic::Protocol, Traffic::Scope);
            while sent < limit {
                traffic().enqueue(&tx, || vec![sent as u8].into())?;
                sent += 1;
            }
            assert!(matches!(
                traffic().enqueue(&tx, || vec![].into()),
                Err(Error::Capacity)
            ));
        }
        for n in sent..LEG {
            Traffic::Control.enqueue(&tx, || vec![n as u8].into())?;
        }
        assert!(matches!(
            Traffic::Control.enqueue(&tx, || vec![].into()),
            Err(Error::Capacity)
        ));
        for n in 0..LEG {
            assert!(matches!(rx.try_recv(),Ok(Outgoing::Data(v,_)) if v[..]==[n as u8]));
        }
        assert!(!Traffic::Protocol.permitted(HostPolicy::Standard, &AtomicBool::new(true)));
        Ok(())
    }

    const BUDGET: u32 = 256 * 1024;

    type Switch = tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>;

    /// A connection to a switch that is played by the test.
    async fn connection() -> (data::Socket, Switch) {
        use crate::meeting::Stream;
        use tungstenite::protocol::Role;
        // The network takes more than the leg may send before it needs an answer.
        let (here, there) = tokio::io::duplex(1 << 20);
        let here = Stream::new(here);
        let wire = data::Socket::from_raw_socket(here, Role::Client, None).await;
        let switch = Switch::from_raw_socket(there, Role::Server, None).await;
        (wire, switch)
    }

    /// A leg to peer 2, for a host that takes so many events at once.
    fn leg(events: usize) -> (Leg, queue::Sender<Outgoing>, queue::Receiver<Event>) {
        let (send, receive) = queue::channel(LEG);
        let (to_host, events) = queue::channel(events);
        let leg = Leg {
            local: Id::from_bytes([1; 8]),
            peer: Id::from_bytes([2; 8]),
            fenced: true,
            online: Default::default(),
            waiting: Default::default(),
            crowd: Default::default(),
            fence: Fence::default(),
            entry: Entry::default(),
            turned_away: AtomicBool::new(false),
            policy: HostPolicy::Standard,
            scope_closed: Default::default(),
            relay_tx: Default::default(),
            to_host,
            receive,
            relay_budget: BUDGET,
        };
        (leg, send, events)
    }

    /// Something from the peer.
    fn packet(n: u8) -> Message {
        let mut bytes = vec![n; 100];
        bytes[..4].copy_from_slice(b"LNM1");
        bytes[4..12].fill(2);
        bytes[12..20].fill(1);
        bytes[36] = 2;
        Message::binary(bytes)
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn a_leg_outlasts_a_switch_that_stands_still_but_not_one_that_is_gone() -> Result<()> {
        use tokio::time::Instant;

        let (wire, mut switch) = connection().await;
        let (mut leg, send, _events) = leg(8);
        let online = leg.online.clone();
        let (_moved, mut moves) = watch::channel(());
        let pump = tokio::spawn(async move { leg.pump(wire, &mut moves).await });
        while !online.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
        tokio::spawn(async move {
            let packet = || Outgoing::Data(vec![7; 1400].into(), Traffic::Protocol);
            while send.send(packet()).await.is_ok() {}
        });

        let start = Instant::now();
        for (seconds, silence) in [(3, 1), (3, 13), (3, 0)] {
            // This also answers the pings, and counts like `switch::Leg::receive`.
            let (mut since, mut left, mut read) = (Instant::now(), BUDGET, 0);
            let end = since + Duration::from_secs(seconds);
            while let Ok(message) = tokio::time::timeout_at(end, switch.next()).await {
                let message = message.unwrap().unwrap();
                if since.elapsed() >= Duration::from_secs(1) {
                    (since, left) = (Instant::now(), BUDGET);
                }
                let rest = left.checked_sub(message.len().max(256) as u32);
                left = rest.expect("the leg stays within the budget");
                read += message.len();
            }
            assert!(read as f64 > 1.6 * f64::from(BUDGET), "{read}");
            tokio::time::sleep(Duration::from_secs(silence)).await;
        }
        assert!(!pump.is_finished());
        let end = pump.await.unwrap();
        assert!(matches!(end, Err(Error::Unavailable)));
        let silence = start.elapsed() - Duration::from_secs(3 + 1 + 3 + 13 + 3);
        assert!((14..18).contains(&silence.as_secs()), "{silence:?}");
        Ok(())
    }

    #[tokio::test]
    async fn the_goodbye_of_a_peer_survives_a_failed_write() -> Result<()> {
        // Chance decides what the leg does first. Each of its writes fails.
        for writes in ["an answer", "a packet", "a ping"].repeat(32) {
            let (wire, mut switch) = connection().await;
            let (mut leg, send, mut events) = leg(8);
            for n in 1..=3 {
                assert!(switch.send(packet(n)).await.is_ok());
                if n == 1 && writes == "an answer" {
                    assert!(switch.send(Message::Ping("1".into())).await.is_ok());
                }
            }
            drop(switch);
            let (moved, mut moves) = watch::channel(());
            if writes == "a ping" {
                let _ = moved.send(());
            }
            // The leg starts with a full queue, so it holds the packet by then.
            for _ in 0..8 {
                let _ = leg.to_host.try_send(Event::Paired(leg.peer));
            }
            let online = leg.online.clone();
            let pump = tokio::spawn(async move { leg.pump(wire, &mut moves).await });
            while !online.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
            if writes == "a packet" {
                let _ = send.try_send(Outgoing::Data(vec![7; 100].into(), Traffic::Protocol));
            }
            let mut arrived = vec![];
            while let Some(event) = events.recv().await {
                if let Event::Packet(bytes) = event {
                    arrived.push(Message::Binary(bytes));
                }
            }
            assert_eq!(arrived, [packet(1), packet(2), packet(3)], "{writes}");
            assert!(pump.await.unwrap().is_err());
            assert!(!online.load(Ordering::Acquire));
        }
        Ok(())
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn the_last_packets_wait_for_a_busy_host() -> Result<()> {
        let (wire, mut switch) = connection().await;
        let (mut leg, _send, mut events) = leg(1);
        assert!(switch.send(Message::Ping("1".into())).await.is_ok());
        for n in 1..=5 {
            assert!(switch.send(packet(n)).await.is_ok());
        }
        drop(switch);
        let (_moved, mut moves) = watch::channel(());
        let pump = tokio::spawn(async move { leg.pump(wire, &mut moves).await });
        let mut arrived = vec![];
        while let Some(event) = events.recv().await {
            if let Event::Packet(bytes) = event {
                arrived.push(Message::Binary(bytes));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(arrived, (1..=5).map(packet).collect::<Vec<_>>());
        assert!(pump.await.unwrap().is_err());
        Ok(())
    }

    /// Runs a leg whose switch does this, and moves the device after a minute.
    /// Returns when the leg has ended, in seconds, if it has within two minutes.
    #[cfg(feature = "simulation")]
    async fn lasts<F: Future<Output = ()> + Send + 'static>(
        switch: impl FnOnce(Switch) -> F,
        moves_after: u64,
    ) -> Option<u64> {
        let (wire, there) = connection().await;
        let (mut leg, send, mut events) = leg(8);
        let start = tokio::time::Instant::now();
        let (moved, mut moves) = watch::channel(());
        let pump = tokio::spawn(async move { leg.pump(wire, &mut moves).await });
        let others = [
            tokio::spawn(switch(there)),
            tokio::spawn(async move { while events.recv().await.is_some() {} }),
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(moves_after)).await;
                let _ = moved.send(());
                std::future::pending().await
            }),
        ];
        let end = tokio::time::timeout(Duration::from_secs(120), pump).await;
        let ended = start.elapsed().as_secs();
        others.iter().for_each(|task| task.abort());
        drop(send);
        end.ok().map(|_| ended)
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn a_leg_notices_soon_that_its_connection_is_dead() -> Result<()> {
        const NEVER: u64 = 1000;
        let answers = |mut switch: Switch| async move { while switch.next().await.is_some() {} };
        let gone = |switch: Switch| async move {
            let _open = switch;
            std::future::pending().await
        };
        // Reads nothing, and still delivers what others had sent before.
        let old = |mut switch: Switch| async move {
            while switch.send(packet(1)).await.is_ok() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            std::future::pending().await
        };
        // One question is enough for a quiet switch, whatever happens.
        assert_eq!(lasts(answers, NEVER).await, None);
        assert_eq!(lasts(answers, 30).await, None);
        let ended = lasts(gone, NEVER).await;
        assert!(matches!(ended, Some(14..=15)), "{ended:?}");
        // After a change of network, only an answer counts.
        assert_eq!(lasts(old, NEVER).await, None);
        let ended = lasts(old, 30).await;
        assert!(matches!(ended, Some(33..=34)), "{ended:?}");
        Ok(())
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn a_busy_leg_answers_the_switch_at_once() -> Result<()> {
        use tokio::time::Instant;

        let (wire, mut switch) = connection().await;
        let (mut leg, send, _events) = leg(8);
        let (_moved, mut moves) = watch::channel(());
        let pump = tokio::spawn(async move { leg.pump(wire, &mut moves).await });
        // Always more than the leg may send.
        tokio::spawn(async move {
            let packet = || Outgoing::Data(vec![7; 1400].into(), Traffic::Protocol);
            while send.send(packet()).await.is_ok() {}
        });
        for round in 0..20 {
            let start = Instant::now();
            let question = Message::binary(QUESTION.to_vec());
            assert!(switch.send(question.clone()).await.is_ok());
            let mut answered = None;
            while let Ok(message) = tokio::time::timeout_at(start + LOOK, switch.next()).await {
                if message.unwrap().unwrap() == question {
                    assert!(answered.replace(start.elapsed()).is_none());
                }
            }
            let waited = answered.expect("an answer");
            assert!(waited < Duration::from_millis(50), "{round}: {waited:?}");
        }
        pump.abort();
        Ok(())
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn refused_legs_take_turns() {
        let crowd = Crowd::default();
        let second = Duration::from_secs(1);
        let waits: Vec<_> = (0..5).map(|_| crowd.wait(second).as_millis()).collect();
        assert_eq!(waits, [1000, 1500, 2000, 2500, 3000]);
        tokio::time::sleep(10 * second).await;
        assert_eq!(crowd.wait(2 * second), 2 * second);
    }

    /// Until this is true.
    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        while !done() {
            assert!(Instant::now() < end, "{what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// A leg that waits for its peer at a real meeting point keeps its place.
    #[tokio::test]
    async fn a_waiting_leg_can_register_again() -> Result<()> {
        use crate::meeting::{Limits, Switch};
        use leynet_core::identity::Identity;
        use leynet_core::mesh::Access;

        let limits = Limits {
            per_source: 2,
            ..Limits::default()
        };
        let switch = Switch::new(limits)?;
        let traffic = switch.traffic();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let endpoint = listener.local_addr()?.to_string();
        let serving = tokio::spawn(async move {
            let _ = switch.serve(listener, None, Fence::default()).await;
        });
        let count = |n: &AtomicU64| n.load(Ordering::Relaxed);
        let contact = Contact {
            name: "Owner".into(),
            card: Identity::generate()?.contact(),
            endpoint: None,
            via: None,
            meet: None,
            automatic: false,
            access: Access::Full,
        };
        let id = Identity::generate()?.into();
        let config = HostConfig::default();
        let (channels, _inbox) =
            Channels::start(&id, &[contact], &endpoint, &config, Fence::default())?;
        until("it waits", || count(&traffic.waiting) == 1).await;
        assert_eq!(count(&traffic.accepted_total), 1);

        // Over a new network at once, and not when the old connection ends.
        let _ = channels.moved.send(());
        until("it registers again", || {
            count(&traffic.accepted_total) == 2 && count(&traffic.waiting) == 1
        })
        .await;
        until("the old one ends", || count(&traffic.connected) == 1).await;

        // There is room for one more, so it moves over to that, and again.
        for accepted in [3, 4] {
            channels.crowd.check.notify_one();
            until("it asks", || count(&traffic.accepted_total) == accepted).await;
            until("one is left", || {
                count(&traffic.connected) == 1 && count(&traffic.waiting) == 1
            })
            .await;
        }
        assert!(!channels.crowd.refused.load(Ordering::Acquire));

        // Without room it stays where it is, and the device learns about that.
        let _other = data::register(endpoint, [9; 8], true, &[9; 32], &Entry::default()).await?;
        until("another one is there", || count(&traffic.waiting) == 2).await;
        channels.crowd.check.notify_one();
        until("it is refused", || {
            channels.crowd.refused.load(Ordering::Acquire)
        })
        .await;
        assert_eq!(count(&traffic.waiting), 2);
        assert_eq!(count(&traffic.accepted_total), 5);
        serving.abort();
        Ok(())
    }
}

//! Outbound WebSocket data-channel manager (`LNR1` `KIND_DATA`).
//!
//! Only the first hop travels through a meeting point. Every record is
//! authenticated end-to-end by Noise (`LNM1`). No application command is
//! retried on disconnect. Reconnects fence stale operations on affected
//! routes while leaving authenticated independent direct sessions intact.

use super::pacer::RelayPacer;
use super::{HostConfig, HostPolicy};
use crate::network::Network;
use futures_util::{SinkExt, StreamExt};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use std::time::{Duration, Instant};
use tokio::sync::mpsc as queue;
use tungstenite::Message;
use zeroize::Zeroizing;

use leynet_core::identity::{Id, KeyHandle};
use leynet_core::mesh::{Contact, Mesh, contact_id, packet_addressed_to, packet_destination};
use leynet_core::{Error, Result};

use crate::Fence;
use crate::meeting::data;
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
    pub(super) stop: Arc<AtomicBool>,
    pub(super) direct_task: Option<tokio::task::JoinHandle<()>>,
    /// Wakes the direct task to notice `stop`.
    pub(super) stopped: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    pub(super) router: Option<std::net::SocketAddrV4>,
    outgoing: BTreeMap<Id, Channel>,
    // Legs to other members while the owner relay is away, with the last time
    // the mesh asked for each. They linger so a flapping owner costs nothing.
    rooms: BTreeMap<Id, (Channel, Instant)>,
    relay_budget: u32,
}

// Packets waiting for one relay leg. About 90 ms at the default relay budget.
const LEG: usize = 256;
const ROOM_LINGER: Duration = Duration::from_secs(30);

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
    fn enqueue(self, queue: &queue::Sender<Outgoing>, packet: Vec<u8>) -> Result<()> {
        let permit = queue.try_reserve().map_err(|_| Error::Capacity)?;
        if queue.capacity() < self.reserve() {
            return Err(Error::Capacity);
        }
        permit.send(Outgoing::Data(packet, self));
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
    Data(Vec<u8>, Traffic),
    Drain(tokio::sync::oneshot::Sender<()>),
}

struct Channel {
    send: queue::Sender<Outgoing>,
    online: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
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
    fence: Fence,
    network: Network,
    policy: HostPolicy,
    scope_closed: Arc<AtomicBool>,
    relay_tx: Arc<AtomicU64>,
    to_host: queue::Sender<Event>,
    receive: queue::Receiver<Outgoing>,
    relay_budget: u32,
}

/// How long a leg waits on the primary relay before it also tries the backup.
const PRIMARY_ONLY: Duration = Duration::from_secs(6);

impl Leg {
    fn valid(&self) -> bool {
        self.fence.valid() && self.network.valid() && !self.receive.is_closed()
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
    async fn pump(&mut self, mut wire: data::Socket) -> Result<()> {
        if !self.valid() {
            return Err(Error::State);
        }
        while self.receive.try_recv().is_ok() {}
        self.online.store(true, Ordering::Release);
        self.reset().await?;
        let mut last = Instant::now();
        let mut pacer = RelayPacer::new(self.relay_budget, tokio::time::Instant::now());
        let mut silent = 0;
        let mut timer = tokio::time::interval(Duration::from_millis(500));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        while self.valid() && last.elapsed() < Duration::from_secs(48) {
            tokio::select! {
                _=timer.tick()=>{
                    // Without an answer for 15 s, the switch gives up a leg, too.
                    silent=if pacer.next().is_none(){silent+1}else{0};
                    if silent>30{return Err(Error::Unavailable);}
                }
                packet=async {pacer.ready().await;self.receive.recv().await}=>{
                    let (packet,traffic)=match packet {
                        Some(Outgoing::Data(bytes,traffic))=>(bytes,traffic),
                        Some(Outgoing::Drain(done))=>{let _=done.send(()); continue;}
                        None=>break,
                    };
                    if !self.valid(){break;}
                    if !traffic.permitted(self.policy,&self.scope_closed){continue;}
                    let bytes=packet.len();
                    data::send(&mut wire,Message::Binary(packet.into())).await?;
                    let now=tokio::time::Instant::now();
                    pacer.charge(now,bytes);
                    if let Traffic::Ip(bytes)=traffic {self.relay_tx.fetch_add(bytes,Ordering::Relaxed);}
                    if let Some(ping)=pacer.ping(now){
                        data::send(&mut wire,Message::Ping(bytes::Bytes::copy_from_slice(&ping))).await?;
                    }
                }
                msg=wire.next()=>{
                    if !self.valid(){break;}
                    match msg {
                        Some(Ok(Message::Binary(bytes)))=>{
                            if !packet_addressed_to(self.peer,self.local,&bytes){return Err(Error::Denied);}
                            last=Instant::now();
                            let _=self.to_host.try_send(Event::Packet(bytes));
                        }
                        Some(Ok(Message::Ping(_)))=>{
                            tokio::time::timeout(Duration::from_secs(4),wire.flush()).await.map_err(|_|Error::Unavailable)?.map_err(|_|Error::Meeting)?;
                            pacer.charge(tokio::time::Instant::now(),0);
                        }
                        Some(Ok(Message::Pong(content)))=>pacer.pong(tokio::time::Instant::now(),&content),
                        _=>return Err(Error::Unavailable),
                    }
                }
            }
        }
        Ok(())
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
        let open = |endpoint: &str| {
            data::open(
                endpoint.to_owned(),
                domain,
                self.local < self.peer,
                label,
                self.network.clone(),
            )
        };
        let Some(backup) = backup else {
            return open(primary).await;
        };
        let first = open(primary);
        tokio::pin!(first);
        match tokio::time::timeout(PRIMARY_ONLY, &mut first).await {
            Ok(Ok(socket)) => return Ok(socket),
            Ok(Err(_)) if !self.valid() => return Err(Error::State),
            Ok(Err(_)) => return open(backup).await,
            Err(_) => {}
        }
        let second = open(backup);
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
    async fn run(
        mut self,
        endpoint: String,
        fallback: Option<String>,
        domain: [u8; 8],
        label: Zeroizing<[u8; 32]>,
    ) {
        let mut delay = 1u32;
        while self.valid() {
            let start = Instant::now();
            if let Ok(socket) = self
                .connect(&endpoint, fallback.as_deref(), domain, &label)
                .await
            {
                let _ = self.pump(socket).await;
            }
            let paired = self.online.swap(false, Ordering::AcqRel);
            if paired && self.reset().await.is_err() {
                return;
            }
            if paired || start.elapsed() > Duration::from_secs(10) {
                delay = 1;
            }
            while self.receive.try_recv().is_ok() {}
            let spread = crate::random::<1>().map_or(0, |b| u32::from(b[0]) % (delay * 4 + 1));
            tokio::time::sleep(Duration::from_millis(u64::from(delay * 10 + spread) * 100)).await;
            delay = (delay * 2).min(8);
        }
    }
}

/// Copies received packets into shared blocks. A block is used again once
/// nobody holds a packet from it, so a steady stream allocates next to nothing.
#[derive(Default)]
pub(super) struct Arrivals(bytes::BytesMut);
impl Arrivals {
    const BLOCK: usize = 32 * 1024;

    pub(super) fn keep(&mut self, packet: &[u8]) -> bytes::Bytes {
        if self.0.capacity() < packet.len() {
            self.0.reserve(Self::BLOCK.max(packet.len()));
        }
        self.0.extend_from_slice(packet);
        self.0.split().freeze()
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
            #[cfg(test)]
            router: None,
            outgoing: BTreeMap::new(),
            rooms: BTreeMap::new(),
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
        let leg = Leg {
            local,
            peer,
            fenced,
            online: online.clone(),
            receive,
            relay_budget: self.relay_budget,
            fence: self.fence.clone(),
            network: self.network.clone(),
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
        ));
        Channel { send, online, task }
    }

    /// Hold a room for each listed member. Drop the others after a linger, or
    /// at once when the directory no longer contains them.
    pub fn meet(&mut self, node: &Mesh, now: Instant) -> Result<()> {
        let wanted = node.meeting_peers(now);
        if wanted.is_empty() && self.rooms.is_empty() {
            return Ok(());
        }
        let runtime = data::runtime()?;
        for peer in wanted {
            if let Some((_, used)) = self.rooms.get_mut(&peer) {
                *used = now;
            } else if !self.outgoing.contains_key(&peer) && self.policy == HostPolicy::Standard {
                let leg = self.leg(node.id(), peer, node.meeting_room(peer)?, false, runtime);
                self.rooms.insert(peer, (leg, now));
            }
        }
        self.rooms.retain(|peer, (_, used)| {
            node.peer_path_revision(*peer).is_some()
                && now.saturating_duration_since(*used) < ROOM_LINGER
        });
        Ok(())
    }

    fn channel(&self, id: Id) -> Option<&Channel> {
        self.outgoing
            .get(&id)
            .or_else(|| self.rooms.get(&id).map(|(leg, _)| leg))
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
                .chain(self.rooms.values().map(|(leg, _)| leg))
                .filter(|leg| leg.online.load(Ordering::Acquire))
                .map(|leg| Self::flush(leg.send.clone())),
        );
        async move {
            queues.await;
        }
    }

    pub fn send(&self, bytes: Vec<u8>, traffic: Traffic) -> Result<()> {
        if !traffic.permitted(self.policy, &self.scope_closed) {
            return Err(Error::Denied);
        }
        let id = packet_destination(&bytes)?;
        // The peer's room may still be opening. That is loss, not a refusal.
        let channel = self.channel(id).ok_or(Error::NoRoute)?;
        if !channel.online.load(Ordering::Acquire) {
            return Err(Error::Unavailable);
        }
        traffic.enqueue(&channel.send, bytes)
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
                traffic().enqueue(&tx, vec![sent as u8])?;
                sent += 1;
            }
            assert!(matches!(
                traffic().enqueue(&tx, vec![]),
                Err(Error::Capacity)
            ));
        }
        for n in sent..LEG {
            Traffic::Control.enqueue(&tx, vec![n as u8])?;
        }
        assert!(matches!(
            Traffic::Control.enqueue(&tx, vec![]),
            Err(Error::Capacity)
        ));
        for n in 0..LEG {
            assert!(matches!(rx.try_recv(),Ok(Outgoing::Data(v,_)) if v==[n as u8]));
        }
        assert!(!Traffic::Protocol.permitted(HostPolicy::Standard, &AtomicBool::new(true)));
        Ok(())
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn a_leg_outlasts_a_switch_that_stands_still_but_not_one_that_is_gone() -> Result<()> {
        use tokio::time::Instant;
        use tokio_tungstenite::WebSocketStream;
        use tungstenite::protocol::Role;
        const BUDGET: u32 = 256 * 1024;

        // The network takes more than the leg may send before it needs an answer.
        let (here, there) = tokio::io::duplex(1 << 20);
        let here: Box<dyn data::Stream> = Box::new(here);
        let wire = WebSocketStream::from_raw_socket(here, Role::Client, None).await;
        let mut switch = WebSocketStream::from_raw_socket(there, Role::Server, None).await;
        let (send, receive) = queue::channel(LEG);
        let (to_host, _events) = queue::channel(8);
        let mut leg = Leg {
            local: Id::from_bytes([1; 8]),
            peer: Id::from_bytes([2; 8]),
            fenced: true,
            online: Default::default(),
            fence: Fence::default(),
            network: Network(None),
            policy: HostPolicy::Standard,
            scope_closed: Default::default(),
            relay_tx: Default::default(),
            to_host,
            receive,
            relay_budget: BUDGET,
        };
        let online = leg.online.clone();
        let pump = tokio::spawn(async move { leg.pump(wire).await });
        while !online.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
        tokio::spawn(async move {
            let packet = || Outgoing::Data(vec![7; 1400], Traffic::Protocol);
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
}

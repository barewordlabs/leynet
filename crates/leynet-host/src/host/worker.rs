//! Background peer I/O worker driving `leynet_core::mesh::Mesh`, optional
//! `/v1/meet` channels, pluggable `PacketDevice` / `attach_ip`, `LNC1` channel
//! inboxes, and optional `LNS1` PSK service gateway forwarding.

use std::collections::{BTreeMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use std::time::{Duration, Instant, SystemTime};

use leynet_core::channel::{
    AppScope,
    routed::{self, Route},
};
use leynet_core::identity::{Id, KeyHandle};
use leynet_core::mesh::{
    Access, Action, ChannelRoute, Contact, DATAGRAM, Datagram, DirectoryState, Layer, Mesh, Status,
    contact_id,
};
#[cfg(feature = "psk-gateway")]
use leynet_core::psk_rpc;
use leynet_core::{Error, Result};
#[cfg(feature = "psk-gateway")]
use zeroize::Zeroizing;

use super::channels::{Channels, Event, Inbox, Traffic};
use super::{CarrierBytes, HostConfig, HostPolicy, Options};
use crate::network::Network;
use crate::platform::PacketDevice;
#[cfg(feature = "psk-gateway")]
use crate::platform::ServiceTransport;

const INTERVAL: Duration = Duration::from_millis(200);
const BATCH: usize = 64;
const MAX_QUEUE: usize = 64;
const MAX_CHANNEL_INBOXES: usize = 128;
const MAX_PEER_INBOXES: usize = 32;
type InboxKey = (Id, AppScope, Option<Route>);
const CHANNEL_INBOX_CAP: usize = 64;

type Packet = (Layer, Vec<u8>);
pub(super) type IpSink = Box<dyn Fn(&[u8]) -> bool + Send>;

#[derive(Debug, Clone)]
pub enum ChannelInbound {
    Frame { path_revision: u64, body: Vec<u8> },
    PathReset { new_revision: Option<u64> },
}

/// Owned, auto-cleaning, `path_revision`-fenced handle to one active `LNC1`
/// peer channel. Does not hold [`super::Host`] locked while exchanging frames.
pub struct ChannelHandle {
    local_id: Id,
    peer: Id,
    scope: AppScope,
    route: Option<Route>,
    path_revision: u64,
    rx: mpsc::Receiver<ChannelInbound>,
    pub(crate) signal: Arc<tokio::sync::Notify>,
    moved: Arc<AtomicBool>,
    core: std::sync::Weak<Mutex<Core>>,
}

struct ChannelInbox {
    revision: u64,
    tx: mpsc::SyncSender<ChannelInbound>,
    owner: Option<Arc<tokio::sync::Notify>>,
    // The route to this peer changed without ending the session.
    moved: Arc<AtomicBool>,
    // A path reset was already announced to this consumer.
    fenced: bool,
    temporary: bool,
}

impl ChannelInbox {
    fn push(&self, event: ChannelInbound) -> bool {
        if self.tx.try_send(event).is_err() {
            return false;
        }
        if let Some(signal) = &self.owner {
            signal.notify_one();
        }
        true
    }
}

/// Devices that may open a name. The roster still decides who can connect.
#[derive(Clone)]
pub(crate) enum Allowed {
    Members,
    Only(Arc<std::collections::BTreeSet<Id>>),
}
impl Allowed {
    fn admits(&self, id: Id) -> bool {
        match self {
            Self::Members => true,
            Self::Only(ids) => ids.contains(&id),
        }
    }
}

/// A peer's first frame. Openers repeat it every 250 ms.
struct Opening {
    revision: u64,
    body: Vec<u8>,
    at: Instant,
    queued: bool,
}
/// A name that this host accepts channels for. Waiting costs no channel: one is
/// opened for a peer only when its first frame arrives.
struct Listening {
    allowed: Allowed,
    signal: Arc<tokio::sync::Notify>,
    queue: VecDeque<Id>,
    openings: BTreeMap<Id, Opening>,
}
const OPENING_LIFE: Duration = Duration::from_secs(2);

/// Reports peers that open the name it was created for.
pub(crate) struct Doorbell {
    key: (AppScope, Route),
    signal: Arc<tokio::sync::Notify>,
    core: std::sync::Weak<Mutex<Core>>,
}
impl Doorbell {
    pub(crate) async fn rung(&self) {
        self.signal.notified().await
    }
    /// The next peer that is still trying. Fails once its worker has stopped.
    pub(crate) fn next(&self) -> Result<Option<Id>> {
        let core = self.core.upgrade().ok_or(Error::State)?;
        let mut core = core.lock().map_err(|_| Error::State)?;
        let now = core.now();
        let listening = core
            .listeners
            .get_mut(&self.key)
            .filter(|l| Arc::ptr_eq(&l.signal, &self.signal))
            .ok_or(Error::State)?;
        while let Some(id) = listening.queue.pop_front() {
            let Some(opening) = listening.openings.get_mut(&id) else {
                continue;
            };
            opening.queued = false;
            if now.saturating_duration_since(opening.at) < OPENING_LIFE {
                return Ok(Some(id));
            }
            listening.openings.remove(&id);
        }
        Ok(None)
    }
}
impl Drop for Doorbell {
    fn drop(&mut self) {
        if let Some(core) = self.core.upgrade()
            && let Ok(mut core) = core.lock()
            && core
                .listeners
                .get(&self.key)
                .is_some_and(|l| Arc::ptr_eq(&l.signal, &self.signal))
        {
            core.listeners.remove(&self.key);
            let scope = self.key.0;
            if !core.listeners.keys().any(|(s, _)| *s == scope) {
                let _ = core.node.listen_scope(scope, false);
            }
        }
    }
}

impl ChannelHandle {
    fn owns(&self, core: &Core) -> bool {
        core.channel_inboxes
            .get(&(self.peer, self.scope, self.route))
            .and_then(|i| i.owner.as_ref())
            .is_some_and(|o| Arc::ptr_eq(o, &self.signal))
    }

    pub(crate) fn current(&self) -> Result<bool> {
        let handle = self.core.upgrade().ok_or(Error::State)?;
        let core = handle.lock().map_err(|_| Error::State)?;
        if !self.owns(&core)
            || !core.authorized()
            || !core.node.has_app_scope(self.peer, self.scope)
        {
            return Err(Error::Denied);
        }
        Ok(core.node.peer_path_revision(self.peer) == Some(self.path_revision))
    }

    /// Whether the route changed since the last call.
    pub(crate) fn take_moved(&self) -> bool {
        self.moved.swap(false, Ordering::AcqRel)
    }

    pub fn local_id(&self) -> Id {
        self.local_id
    }

    pub fn peer(&self) -> Id {
        self.peer
    }

    pub fn scope(&self) -> AppScope {
        self.scope
    }

    pub fn path_revision(&self) -> u64 {
        self.path_revision
    }

    pub fn send_frame(&self, frame: &[u8]) -> Result<()> {
        self.send_prioritized(frame, Some(crate::Priority::Normal))
    }
    // The pump can be the last owner of the entire network. Keep it alive
    // until this peer's final ACK and close have reached the local socket.
    // Drop the channel inbox before waiting so a new open is independent.
    pub(crate) fn drain_relay(&self) -> Option<impl Future<Output = ()> + Send + 'static + use<>> {
        let handle = self.core.upgrade()?;
        let core = handle.lock().ok()?;
        let channels = core.channels.as_ref()?;
        let status = core.node.peer_status(self.peer, core.now())?;
        let id = match status.via {
            Some(owner) => Id::parse(&owner).ok()?,
            None => self.peer,
        };
        channels.drain_leg(id)
    }

    pub(crate) fn send_prioritized(
        &self,
        frame: &[u8],
        priority: Option<crate::Priority>,
    ) -> Result<()> {
        let handle = self.core.upgrade().ok_or(Error::State)?;
        let mut core = handle.lock().map_err(|_| Error::State)?;
        if !self.owns(&core)
            || !core.authorized()
            || core.node.peer_path_revision(self.peer) != Some(self.path_revision)
        {
            return Err(Error::State);
        }
        let now = core.now();
        let direct = core.node.uses_shortcut(self.peer, now);
        let choices = match &mut core.paths {
            Some(paths) => paths.choose(
                self.peer,
                frame.len() + 55,
                priority.unwrap_or(crate::Priority::Interactive),
                now,
                direct,
            ),
            None => [Some(ChannelRoute::Automatic), None, None],
        };
        let mut last = Error::NoRoute;
        for route in choices.into_iter().flatten() {
            let datagram = match core
                .node
                .channel_route(self.peer, self.scope, frame, now, route)
            {
                Ok((d, _)) => d,
                Err(Error::Unavailable) => continue,
                Err(e) => return Err(e),
            };
            let result = if route == ChannelRoute::Carrier {
                let port = core
                    .paths
                    .as_ref()
                    .and_then(|p| p.port.as_ref())
                    .ok_or(Error::State)?;
                port.try_send(datagram.0, datagram.1)
            } else {
                core.send_traffic(datagram, priority.map_or(Traffic::Protocol, Traffic::Scope))
            };
            match result {
                Err(e @ (Error::Capacity | Error::NoRoute | Error::Unavailable)) => {
                    if route == ChannelRoute::Carrier
                        && let Some(r) = core
                            .paths
                            .as_mut()
                            .and_then(|p| p.routes.get_mut(&self.peer))
                    {
                        r.carrier_retry =
                            Some(now + Duration::from_millis(250 << r.refusals.min(5)));
                        r.refusals = r.refusals.saturating_add(1);
                        r.links[1] = Default::default();
                    }
                    last = e;
                }
                Ok(()) if route == ChannelRoute::Carrier => {
                    if let Some(r) = core
                        .paths
                        .as_mut()
                        .and_then(|p| p.routes.get_mut(&self.peer))
                    {
                        r.carrier_retry = None;
                        r.refusals = 0;
                    }
                    return Ok(());
                }
                done => return done,
            }
        }
        Err(last)
    }

    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> std::result::Result<ChannelInbound, mpsc::RecvTimeoutError> {
        let event = self.rx.recv_timeout(timeout)?;
        let handle = self
            .core
            .upgrade()
            .ok_or(mpsc::RecvTimeoutError::Disconnected)?;
        let core = handle
            .lock()
            .map_err(|_| mpsc::RecvTimeoutError::Disconnected)?;
        if !self.owns(&core)
            || !core.authorized()
            || !core.node.has_app_scope(self.peer, self.scope)
            || (matches!(event, ChannelInbound::Frame { .. })
                && core.node.peer_path_revision(self.peer) != Some(self.path_revision))
        {
            return Err(mpsc::RecvTimeoutError::Disconnected);
        }
        Ok(event)
    }
}

impl Drop for ChannelHandle {
    fn drop(&mut self) {
        if let Some(handle) = self.core.upgrade()
            && let Ok(mut core) = handle.lock()
            && self.owns(&core)
            && let Some(inbox) = core
                .channel_inboxes
                .remove(&(self.peer, self.scope, self.route))
            && inbox.temporary
            && !core
                .channel_inboxes
                .keys()
                .any(|&(id, scope, _)| id == self.peer && scope == self.scope)
        {
            core.node.revoke_app_scope(self.peer, self.scope);
        }
    }
}

#[cfg(feature = "psk-gateway")]
struct PendingPsk {
    peer: Id,
    revision: u64,
    expected: psk_rpc::ExpectedReply,
    reply: mpsc::SyncSender<Vec<u8>>,
}

#[cfg(feature = "psk-gateway")]
enum Destination {
    Lan(UdpSocket),
    Transport(Box<dyn ServiceTransport>),
}

#[cfg(feature = "psk-gateway")]
impl Destination {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Lan(s) => {
                s.send(bytes)?;
                Ok(())
            }
            Self::Transport(t) => t.send(bytes),
        }
    }

    fn try_recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Lan(s) => {
                let mut buf = [0u8; psk_rpc::MAX + 1];
                match s.recv(&mut buf) {
                    Ok(n) => Ok(Some(buf[..n].to_vec())),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        Ok(None)
                    }
                    Err(e) => Err(e.into()),
                }
            }
            Self::Transport(t) => t.try_recv(),
        }
    }
}

/// Bounded `LNS1` service gateway forwarding only valid-sized `LNS1` frames to
/// one owner-configured local/LAN target or in-process [`ServiceTransport`].
#[cfg(feature = "psk-gateway")]
struct Gateway {
    dest: Destination,
    max_body: usize,
    pending: BTreeMap<[u8; 8], (Id, Instant)>,
}

#[cfg(feature = "psk-gateway")]
impl Gateway {
    fn lan(to: SocketAddr, max_body: usize) -> Result<Self> {
        leynet_core::mesh::validate_endpoint(to)?;
        let ip = to.ip().to_canonical();
        if !matches!(
            ip,
            std::net::IpAddr::V4(ip) if ip.is_private() || ip.is_link_local() || ip.is_loopback()
        ) {
            return Err(Error::Configuration);
        }
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.connect(to)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            dest: Destination::Lan(socket),
            max_body,
            pending: BTreeMap::new(),
        })
    }

    fn transport(transport: Box<dyn ServiceTransport>, max_body: usize) -> Self {
        Self {
            dest: Destination::Transport(transport),
            max_body,
            pending: BTreeMap::new(),
        }
    }

    fn send(&mut self, from: Id, bytes: &[u8], now: Instant) -> Result<()> {
        self.pending.retain(|_, (_, expiry)| now < *expiry);
        let (id, kind, data) = psk_rpc::parse(bytes)?;
        match kind {
            0 if data.len() == 48 && self.pending.len() < 8 && !self.pending.contains_key(&id) => {
                self.pending
                    .insert(id, (from, now + Duration::from_secs(12)));
            }
            2 if data.len() <= 16 + self.max_body
                && self.pending.get(&id).is_some_and(|(peer, _)| *peer == from) => {}
            _ => return Err(Error::Denied),
        }
        self.dest.send(bytes)
    }

    fn poll(&mut self, core: &mut Core, now: Instant) {
        for _ in 0..8 {
            let Ok(Some(bytes)) = self.dest.try_recv() else {
                break;
            };
            let Ok((id, kind, _)) = psk_rpc::parse(&bytes) else {
                continue;
            };
            let Some(&(peer, expires)) = self.pending.get(&id) else {
                continue;
            };
            if now >= expires || !matches!(kind, 1 | 3) {
                continue;
            }
            if kind == 3 {
                self.pending.remove(&id);
            }
            if let Ok(response) = core.node.seal_service_reply(peer, &bytes, now) {
                let _ = core.send(response);
            }
        }
    }
}

/// Application-owned datagram link. The worker calls this under its mesh
/// lock. Enqueue the complete encrypted datagram without blocking or
/// re-entering LeyNet. Return Capacity on a full queue. Capacity, NoRoute
/// and Unavailable guarantee that no bytes were accepted. If acceptance
/// is ambiguous, return DeliveryUncertain to prevent multipath fallback.
pub trait DatagramCarrier: Send + Sync {
    /// Called from drive(None). A multipath transport can request authenticated
    /// samples for recently active destinations without seeing session keys.
    fn sample_paths(
        &self,
        _now: Instant,
        _make: &mut dyn FnMut(Id, [u8; 16], usize) -> Result<Datagram>,
    ) {
    }
    /// Only invoked after replay and session authentication.
    fn path_sample(&self, _peer: Id, _token: [u8; 16], _now: Instant) {}
    /// Return immediately with one managed ciphertext, or None when idle.
    fn try_receive(&self) -> Option<Vec<u8>> {
        None
    }
    fn try_send(&self, destination: SocketAddr, packet: Vec<u8>) -> Result<()>;
}

enum Port {
    Udp(UdpSocket),
    External(Arc<dyn DatagramCarrier>),
}

struct Core {
    stop: Arc<AtomicBool>,
    policy: HostPolicy,
    direct_established: bool,
    direct_lost: bool,
    network: Network,
    bytes: CarrierBytes,
    node: Mesh,
    paths: Option<Paths>,
    socket: Port,
    // For managed direct paths. The socket above serves IPv4.
    ipv6: Option<UdpSocket>,
    switch_marker: SocketAddr,
    channels: Option<Channels>,
    inbound: VecDeque<Packet>,
    ip_sink: Option<IpSink>,
    errors: u64,
    #[cfg(feature = "psk-gateway")]
    max_psk_body: usize,
    #[cfg(feature = "psk-gateway")]
    max_psk_inflight: usize,
    #[cfg(feature = "psk-gateway")]
    shared_service: Option<(Id, Gateway)>,
    #[cfg(feature = "psk-gateway")]
    waiting: Vec<PendingPsk>,
    channel_inboxes: BTreeMap<InboxKey, ChannelInbox>,
    listeners: BTreeMap<(AppScope, Route), Listening>,
}

struct Paths {
    port: Option<Arc<dyn DatagramCarrier>>,
    policy: Arc<dyn crate::PathPolicy>,
    routes: crate::multipath::PathTable<RouteHistory>,
}
struct RouteHistory {
    active: Instant,
    sampled: Option<Instant>,
    selected: usize,
    links: [crate::multipath::Monitor; 3],
    carrier_retry: Option<Instant>,
    refusals: u8,
}
impl Paths {
    fn choose(
        &mut self,
        id: Id,
        size: usize,
        priority: crate::Priority,
        now: Instant,
        direct: bool,
    ) -> [Option<ChannelRoute>; 3] {
        let mut result = [None; 3];
        let to = leynet_core::mesh::carrier_address(id);
        let history = self
            .routes
            .touch(id, self.policy.history_capacity(), || RouteHistory {
                active: now,
                sampled: None,
                selected: if direct { 2 } else { 0 },
                links: Default::default(),
                carrier_retry: None,
                refusals: 0,
            });
        history.active = now;
        let margin = if priority == crate::Priority::Interactive {
            1000
        } else {
            5000
        };
        let mut ranks = [(u64::MAX, usize::MAX); 3];
        let mut count = 0;
        for (index, path) in history.links.iter().enumerate() {
            let q = path.quality(Default::default());
            if index == 2 && !direct
                || index == 1
                    && (history.carrier_retry.is_some_and(|t| t > now)
                        || self.port.is_none()
                        || path.data.verified_size < size
                        || q.mtu < size
                        || q.loss_per_mille >= 250)
            {
                continue;
            }
            if let Some(mut cost) = self.policy.score(index, to, q) {
                cost = self.policy.traffic_cost(index, priority, cost);
                if index != history.selected {
                    cost = cost.saturating_add(margin);
                }
                ranks[count] = (cost, index);
                count += 1;
            }
        }
        ranks[..count].sort_unstable();
        for (i, &(_, index)) in ranks[..count].iter().enumerate() {
            if i == 0 {
                history.selected = index;
            }
            result[i] = Some(match index {
                0 if direct => ChannelRoute::Primary,
                1 => ChannelRoute::Carrier,
                _ => ChannelRoute::Automatic,
            });
        }
        result
    }
}
impl Core {
    fn probe_routes(&mut self, now: Instant) {
        let Some(paths) = &mut self.paths else { return };
        paths
            .routes
            .retain(|_, r| now.saturating_duration_since(r.active) < Duration::from_secs(60));
        let low = paths.policy.low_power();
        // Cool down idle and persistently lossy paths before spending the
        // probe budget. An idle peer must not starve active destinations.
        let mut due = paths
            .routes
            .iter_mut()
            .filter(|(_, r)| {
                let idle = now.saturating_duration_since(r.active) >= Duration::from_secs(10);
                let lossy = r.links[r.selected].data.loss_per_mille >= 500;
                let seconds = match (low, idle, lossy) {
                    (true, true, _) => 24,
                    (true, _, true) => 12,
                    (true, _, _) | (_, true, _) => 8,
                    (_, _, true) => 3,
                    _ => 1,
                };
                r.sampled.is_none_or(|t| {
                    now.saturating_duration_since(t) >= Duration::from_secs(seconds)
                })
            })
            .collect::<Vec<_>>();
        due.sort_by_key(|(_, r)| r.sampled);
        let mut send = vec![];
        for (&id, r) in due.into_iter().take(if low { 4 } else { 16 }) {
            r.sampled = Some(now);
            let direct = self.node.uses_shortcut(id, now);
            if !direct && paths.port.is_none() {
                continue;
            }
            let to = leynet_core::mesh::carrier_address(id);
            if paths
                .policy
                .score(0, to, r.links[0].quality(Default::default()))
                .is_some()
                && let Some((token, _)) = r.links[0].issue(now, 96)
                && let Ok(d) = self.node.primary_probe(id, token, now)
            {
                send.push(d);
            }
            if direct
                && paths
                    .policy
                    .score(2, to, r.links[2].quality(Default::default()))
                    .is_some()
                && let Some((token, size)) = r.links[2].issue(now, 96)
                && let Ok(d) = self.node.path_probe(id, token, size, now)
            {
                send.push(d);
            }
            if let Some(port) = &paths.port
                && r.carrier_retry.is_none_or(|t| t <= now)
                && paths
                    .policy
                    .score(1, to, r.links[1].quality(Default::default()))
                    .is_some()
                && let Some((token, size)) = r.links[1].issue(now, 1344)
                && let Ok(Datagram(address, bytes)) = self.node.carrier_probe(id, token, size, now)
            {
                let _ = port.try_send(address, bytes);
            }
        }
        if let Some(port) = &paths.port
            && !low
        {
            port.sample_paths(now, &mut |id, token, size| {
                let to = leynet_core::mesh::carrier_address(id);
                if paths.routes.get(&id).is_none()
                    || paths.policy.score(1, to, Default::default()).is_none()
                {
                    return Err(Error::Denied);
                }
                self.node.carrier_probe(id, token, size, now)
            });
        }
        for d in send {
            let _ = self.send(d);
        }
    }
    fn reset(&mut self, id: Id, meeting: bool) {
        if let Some(paths) = &mut self.paths {
            paths.routes.remove(&id);
        }
        if meeting {
            self.node.reset_meeting_leg(id, self.now());
        } else {
            self.node.reset_peer_path_at(id, self.now());
        }
        self.announce_fences();
    }
    // Peers can also end their own sessions, so every tick looks again.
    fn announce_fences(&mut self) {
        let Core {
            node,
            #[cfg(feature = "psk-gateway")]
            waiting,
            channel_inboxes,
            ..
        } = self;
        #[cfg(feature = "psk-gateway")]
        waiting.retain(|p| node.peer_path_revision(p.peer) == Some(p.revision));
        for (&(peer, _, _), inbox) in channel_inboxes.iter_mut() {
            let current_rev = node.peer_path_revision(peer);
            if current_rev != Some(inbox.revision) && !inbox.fenced {
                inbox.fenced = inbox.push(ChannelInbound::PathReset {
                    new_revision: current_rev,
                });
            }
        }
    }
    // Repair at once over a new route. Raw consumers keep their own timers.
    fn announce_route(&self, peer: Option<Id>) {
        for (&(id, _, route), inbox) in &self.channel_inboxes {
            if route.is_some()
                && peer.is_none_or(|peer| peer == id)
                && let Some(signal) = &inbox.owner
            {
                inbox.moved.store(true, Ordering::Release);
                signal.notify_one();
            }
        }
    }
    fn farewell(&mut self) {
        let now = self.now();
        for datagram in self.node.farewell(now) {
            let _ = self.send(datagram);
        }
    }
    fn register(
        &mut self,
        peer: Id,
        scope: AppScope,
        // With the number of frames to hold for a slow consumer.
        route: Option<(Route, usize)>,
        owner: Option<Arc<tokio::sync::Notify>>,
    ) -> Result<(u64, mpsc::Receiver<ChannelInbound>, Arc<AtomicBool>)> {
        self.check_scope(scope)?;
        let depth = route.map_or(CHANNEL_INBOX_CAP, |(_, depth)| depth);
        let route = route.map(|(route, _)| route);
        let revision = self
            .node
            .peer_path_revision(peer)
            .ok_or(Error::ServiceUnavailable)?;
        let key = (peer, scope, route);
        let previous = self.channel_inboxes.get(&key);
        if let Some(old) = previous {
            // Bare inboxes have no ownership token and require explicit closure.
            if old.revision == revision || old.owner.is_none() || owner.is_none() {
                return Err(Error::State);
            }
        } else if self.channel_inboxes.len() >= MAX_CHANNEL_INBOXES
            || self
                .channel_inboxes
                .keys()
                .filter(|(p, _, _)| *p == peer)
                .count()
                >= MAX_PEER_INBOXES
        {
            return Err(Error::Capacity);
        }
        let mut temporary = !self.node.has_app_scope(peer, scope);
        for (&(p, s, r), inbox) in &self.channel_inboxes {
            if p == peer && s == scope {
                // A raw consumer owns the entire scope. Routed consumers can share it.
                if r.is_some() != route.is_some() {
                    return Err(Error::State);
                }
                temporary |= inbox.temporary;
            }
        }
        let temporary = owner.is_some() && temporary;
        if owner.is_some() {
            self.node.grant_app_scope(peer, scope)?;
        }
        let (tx, rx) = mpsc::sync_channel(depth);
        let moved = Arc::new(AtomicBool::new(false));
        let inbox = ChannelInbox {
            revision,
            tx,
            owner,
            moved: moved.clone(),
            fenced: false,
            temporary,
        };
        // Answer the frame that rang instead of waiting for the peer's next one.
        if let Some(route) = route
            && let Some(listening) = self.listeners.get_mut(&(scope, route))
            && let Some(opening) = listening.openings.remove(&peer)
            && opening.revision == revision
        {
            inbox.push(ChannelInbound::Frame {
                path_revision: revision,
                body: opening.body,
            });
        }
        self.channel_inboxes.insert(key, inbox);
        Ok((revision, rx, moved))
    }

    fn new(
        node: Mesh,
        socket: Port,
        channels: Option<Channels>,
        config: &HostConfig,
        stop: &Arc<AtomicBool>,
    ) -> Self {
        let switch_marker = node.config().port_plan.switch_marker();
        Self {
            policy: config.policy,
            direct_established: false,
            direct_lost: false,
            network: Network(config.network.clone()),
            stop: stop.clone(),
            bytes: CarrierBytes::default(),
            paths: (node.is_managed() && config.policy == HostPolicy::Standard).then(|| Paths {
                port: config.transport.clone(),
                policy: config.path_policy.clone(),
                routes: Default::default(),
            }),
            node,
            socket,
            ipv6: None,
            switch_marker,
            channels,
            inbound: VecDeque::new(),
            ip_sink: None,
            errors: 0,
            #[cfg(feature = "psk-gateway")]
            max_psk_body: config.max_psk_body,
            #[cfg(feature = "psk-gateway")]
            max_psk_inflight: config.max_psk_inflight,
            #[cfg(feature = "psk-gateway")]
            shared_service: None,
            #[cfg(feature = "psk-gateway")]
            waiting: Vec::new(),
            channel_inboxes: BTreeMap::new(),
            listeners: BTreeMap::new(),
        }
    }
    fn now(&self) -> Instant {
        match self.socket {
            Port::Udp(_) => Instant::now(),
            Port::External(_) => tokio::time::Instant::now().into_std(),
        }
    }

    // Once a direct-only session loses its path, a fresh worker is required.
    // Keep counters available to the caller after the cutoff.
    fn observe_direct(&mut self, now: Instant) -> bool {
        let ready = self.node.pair_direct_ready(now);
        if !self.policy.permits_ip(false) && self.direct_established && !ready {
            self.direct_lost = true;
            self.inbound.clear();
        }
        self.direct_established |= ready;
        ready && !self.direct_lost
    }

    fn check_scope(&self, scope: AppScope) -> Result<()> {
        if !self.policy.permits_scope(scope)
            || self
                .channels
                .as_ref()
                .is_some_and(|c| c.scope_closed.load(Ordering::Acquire))
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn authorized(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
            && self.network.valid()
            && self.channels.as_ref().is_none_or(|c| c.fence.valid())
    }

    fn send(&mut self, datagram: Datagram) -> Result<()> {
        self.send_traffic(datagram, Traffic::Control)
    }

    fn send_traffic(&mut self, Datagram(to, bytes): Datagram, traffic: Traffic) -> Result<()> {
        if !self.authorized() {
            return Err(Error::State);
        }
        if let Some(channels) = &self.channels
            && to == self.switch_marker
        {
            return channels.send(bytes, traffic);
        }
        match &self.socket {
            Port::Udp(socket) => {
                let socket = match &self.ipv6 {
                    Some(ipv6) if to.is_ipv6() => ipv6,
                    _ => socket,
                };
                if !matches!(socket.send_to(&bytes, to), Ok(n) if n == bytes.len()) {
                    self.errors = self.errors.saturating_add(1);
                    return Err(Error::Unavailable);
                }
            }
            Port::External(port) => port.try_send(to, bytes)?,
        }
        if let Traffic::Ip(n) = traffic {
            self.bytes.direct_tx = self.bytes.direct_tx.saturating_add(n);
        }
        Ok(())
    }

    fn outbound(&mut self, layer: Layer, packet: &[u8]) -> Result<()> {
        if !self.policy.permits_ip(true)
            || (self.policy != HostPolicy::Standard && layer != Layer::Ip)
        {
            return Err(Error::Denied);
        }
        let now = self.now();
        if !self.policy.permits_ip(false) && !self.observe_direct(now) {
            return Err(Error::NoRoute);
        }
        let packets = self.node.transmit(layer, packet, now);
        if packets.is_empty() {
            self.errors = self.errors.saturating_add(1);
            return Err(Error::NoRoute);
        }
        let mut result = Ok(());
        for bytes in packets {
            let traffic = if layer == Layer::Ip {
                Traffic::Ip(packet.len() as u64)
            } else {
                Traffic::Control
            };
            if let Err(error) = self.send_traffic(bytes, traffic) {
                result = Err(error);
            }
        }
        result
    }

    fn receive(
        &mut self,
        from: SocketAddr,
        data: &[u8],
        #[cfg(feature = "psk-gateway")] gateway: &mut Option<Gateway>,
        now: Instant,
    ) -> Result<()> {
        let action = self.node.receive(from, data, now)?;
        self.dispatch(
            action,
            from,
            #[cfg(feature = "psk-gateway")]
            gateway,
            now,
        )
    }
    fn dispatch(
        &mut self,
        action: Action,
        from: SocketAddr,
        #[cfg(feature = "psk-gateway")] gateway: &mut Option<Gateway>,
        now: Instant,
    ) -> Result<()> {
        match action {
            Action::PathSample { peer, token } => {
                if let Port::External(port) = &self.socket {
                    port.path_sample(peer, token, now);
                }
                if let Some(paths) = &mut self.paths {
                    if let Some(port) = &paths.port {
                        port.path_sample(peer, token, now);
                    }
                    if let Some(route) = paths.routes.get_mut(&peer) {
                        for path in &mut route.links {
                            path.complete(token, now);
                        }
                    }
                }
            }
            Action::Send(packet) => self.send(packet)?,
            Action::Introduce(a, b) => {
                self.send(a)?;
                self.send(b)?;
            }
            Action::Frame(layer, bytes) => {
                if !self.authorized() {
                    return Err(Error::State);
                }
                if layer == Layer::Ip {
                    let direct = self.channels.is_none() || from != self.switch_marker;
                    if !self.policy.permits_ip(direct) || self.direct_lost {
                        return Err(Error::Denied);
                    }
                    let counter = if direct {
                        &mut self.bytes.direct_rx
                    } else {
                        &mut self.bytes.relay_rx
                    };
                    *counter = counter.saturating_add(bytes.len() as u64);
                }
                if let Some(sink) = self.ip_sink.as_ref() {
                    if layer != Layer::Ip || !sink(&bytes) {
                        return Err(Error::Denied);
                    }
                    return Ok(());
                }
                if self.inbound.len() == MAX_QUEUE {
                    self.inbound.pop_front();
                    self.errors = self.errors.saturating_add(1);
                }
                self.inbound.push_back((layer, bytes));
            }
            #[cfg(feature = "psk-gateway")]
            Action::Service {
                from,
                reply: false,
                body,
            } => {
                if !self.authorized() {
                    return Err(Error::State);
                }
                if let Some((owner, local)) = &mut self.shared_service {
                    if from != *owner {
                        return Err(Error::Denied);
                    }
                    local.send(from, &body, now)?;
                } else {
                    gateway
                        .as_mut()
                        .ok_or(Error::Denied)?
                        .send(from, &body, now)?;
                }
            }
            #[cfg(feature = "psk-gateway")]
            Action::Service {
                from,
                reply: true,
                body,
            } => {
                if let Some(p) = self
                    .waiting
                    .iter()
                    .find(|p| p.peer == from && p.expected.matches(&body))
                {
                    let _ = p.reply.try_send(body);
                }
            }
            #[cfg(not(feature = "psk-gateway"))]
            Action::Service { .. } => {
                return Err(Error::Denied);
            }
            Action::Channel {
                from,
                scope,
                path_revision,
                body,
            } => {
                let (route, opens) = if body.starts_with(routed::PREFIX) {
                    let packet = routed::Packet::decode(&body)?;
                    (Some(packet.route), packet.opens())
                } else {
                    (None, false)
                };
                if let Some(inbox) = self.channel_inboxes.get(&(from, scope, route)) {
                    if !inbox.push(ChannelInbound::Frame {
                        path_revision,
                        body,
                    }) {
                        self.errors = self.errors.saturating_add(1);
                    }
                } else if opens
                    && self.node.peer_access(from).is_some_and(|a| a.service())
                    && let Some(route) = route
                    && let Some(listening) = self.listeners.get_mut(&(scope, route))
                    && listening.allowed.admits(from)
                {
                    let opening = listening.openings.entry(from).or_insert(Opening {
                        revision: 0,
                        body: Vec::new(),
                        at: now,
                        queued: false,
                    });
                    (opening.revision, opening.body, opening.at) = (path_revision, body, now);
                    if !std::mem::replace(&mut opening.queued, true) {
                        listening.queue.push_back(from);
                        listening.signal.notify_one();
                    }
                }
            }
            Action::None => {}
        }
        Ok(())
    }
}

pub(super) struct Worker {
    core: Arc<Mutex<Core>>,
    stop: Arc<AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
    switched: bool,
    pub interface: Option<String>,
    pub options: Options,
}

impl Worker {
    pub(crate) fn external(
        node: Mesh,
        port: Arc<dyn DatagramCarrier>,
        config: &HostConfig,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let core = Arc::new(Mutex::new(Core::new(
            node,
            Port::External(port),
            None,
            config,
            &stop,
        )));
        Self {
            core,
            stop,
            task: None,
            switched: false,
            interface: None,
            options: Options::default(),
        }
    }
    pub(super) fn switch_carrier(&self, next: Arc<dyn DatagramCarrier>) -> Result<()> {
        let mut core = self.core()?;
        let Port::External(port) = &mut core.socket else {
            return Err(Error::Denied);
        };
        *port = next;
        Ok(())
    }
    pub(crate) fn step(&self, incoming: Option<(SocketAddr, Vec<u8>)>) -> Result<()> {
        let mut core = self.core()?;
        if !matches!(core.socket, Port::External(_)) {
            return Err(Error::Denied);
        }
        let now = core.now();
        if let Some((from, bytes)) = incoming {
            if bytes.len() > DATAGRAM {
                return Err(Error::Packet);
            }
            #[cfg(feature = "psk-gateway")]
            let result = core.receive(from, &bytes, &mut None, now);
            #[cfg(not(feature = "psk-gateway"))]
            let result = core.receive(from, &bytes, now);
            if result.is_err() {
                core.errors = core.errors.saturating_add(1);
            }
        } else {
            for datagram in core.node.tick(now) {
                core.send(datagram)?;
            }
            if let Port::External(port) = &core.socket {
                let port = port.clone();
                port.sample_paths(now, &mut |peer, token, size| {
                    core.node.path_probe(peer, token, size, now)
                });
            }
        }
        Ok(())
    }

    pub fn switched(&self) -> bool {
        self.switched
    }

    pub fn start(
        mut node: Mesh,
        mut options: Options,
        transport: Option<(Channels, Inbox)>,
        custom_device: Option<Box<dyn PacketDevice>>,
        config: &HostConfig,
    ) -> Result<Self> {
        let network = Network(config.network.clone());
        if network.0.is_some() && options.gateway.is_some() {
            return Err(Error::Denied);
        }
        #[cfg(feature = "psk-gateway")]
        let max_psk_body = config.max_psk_body;

        if options.ipv6
            && node.status(Instant::now()).iter().any(|p| {
                p.via.is_none() && p.meet.is_none() && p.endpoint.is_none_or(|a| a.is_ipv4())
            })
        {
            return Err(Error::Configuration);
        }
        if !options.ipv6
            && node
                .status(Instant::now())
                .iter()
                .any(|p| p.endpoint.is_some_and(|a| a.is_ipv6()))
        {
            return Err(Error::Configuration);
        }

        let socket = network.udp(SocketAddr::new(
            if options.ipv6 {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            },
            options.port,
        ))?;
        if !options.ipv6 && !node.local_discovery() && !node.is_managed() {
            socket.set_broadcast(true)?;
        }
        options.port = socket.local_addr()?.port();

        #[cfg(feature = "psk-gateway")]
        let mut gateway = options
            .gateway
            .map(|to| Gateway::lan(to, max_psk_body))
            .transpose()?;
        #[cfg(feature = "psk-gateway")]
        let has_gateway = gateway.is_some();
        #[cfg(not(feature = "psk-gateway"))]
        if options.gateway.is_some() {
            return Err(Error::Denied);
        }
        #[cfg(not(feature = "psk-gateway"))]
        let has_gateway = false;
        node.set_gateway(has_gateway);

        let mut device: Option<Box<dyn PacketDevice>> = match (custom_device, options.layer) {
            (Some(_), Some(_)) => return Err(Error::Configuration),
            (Some(dev), None) => Some(dev),
            (None, Some(layer)) => {
                #[cfg(feature = "tun")]
                {
                    Some(Box::new(crate::platform::TunPacketDevice::open(
                        node.id(),
                        &node.config().address_plan,
                        layer,
                    )?))
                }
                #[cfg(not(feature = "tun"))]
                {
                    let _ = layer;
                    return Err(Error::Interface);
                }
            }
            (None, None) => None,
        };
        let interface = device.as_ref().map(|d| d.name().to_owned());

        let io = socket.try_clone()?;
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&stop);
        let runtime = crate::meeting::data::runtime()?;
        io.set_nonblocking(true)?;
        let interval = Duration::from_millis(if interface.is_some() {
            5
        } else if has_gateway {
            30
        } else {
            160
        });
        let switched = transport.is_some();
        let switch_marker = node.config().port_plan.switch_marker();
        let (mut channels, mut inbox) =
            transport.map_or((None, None), |(c, rx)| (Some(c), Some(rx)));
        let mut ipv6 = None;
        if node.is_managed()
            && let Some(channels) = &mut channels
        {
            // Not every device or network has IPv6. Managed paths work without.
            ipv6 = network
                .udp((std::net::Ipv6Addr::UNSPECIFIED, 0).into())
                .ok();
            let receiver = ipv6.as_ref().map(UdpSocket::try_clone).transpose()?;
            channels.direct(socket.try_clone()?, receiver)?;
        }

        let mut core = Core::new(node, Port::Udp(socket), channels, config, &stop);
        core.ipv6 = ipv6;
        let core = Arc::new(Mutex::new(core));

        let thread_core = Arc::clone(&core);
        let interface_enabled = interface.is_some();
        let io = if switched {
            None
        } else {
            let _enter = runtime.enter();
            Some(tokio::net::UdpSocket::from_std(io)?)
        };
        let handle = runtime.spawn(async move {
            let mut due = Instant::now();
            let mut buffer = [0u8; DATAGRAM + 1];
            // Handle everything that already arrived under one lock. Resets stay
            // ordered with the packets around them.
            let mut batch: Vec<(Vec<u8>, SocketAddr)> = Vec::with_capacity(BATCH);
            let mut held = None;
            let mut alone = false;
            let (mut ticked, mut wall) = (Instant::now(), SystemTime::now());
            while !cancel.load(Ordering::Acquire) {
                if let Some(inbox) = &mut inbox {
                    let timeout = Duration::from_millis(if interface_enabled { 5 } else { 25 });
                    let event = match held.take() {
                        Some(event) => Ok(event),
                        None => match tokio::time::timeout(timeout, inbox.recv()).await {
                            Ok(Some(event)) => Ok(event),
                            Ok(None) => break,
                            Err(_) => Err(()),
                        },
                    };
                    match event {
                        Ok(Event::Reset(id)) => {
                            let Ok(mut core) = thread_core.lock() else {
                                break;
                            };
                            if core.node.peer_path_revision(id).is_some_and(|n| n > 0)
                                && matches!(
                                    core.policy,
                                    HostPolicy::Setup { .. } | HostPolicy::Verifying { .. }
                                )
                            {
                                cancel.store(true, Ordering::Release);
                                core.channel_inboxes.clear();
                                core.channels = None;
                                break;
                            }
                            core.reset(id, true);
                            due = Instant::now();
                            continue;
                        }
                        Ok(Event::Paired(id)) => {
                            let Ok(core) = thread_core.lock() else {
                                break;
                            };
                            core.announce_route(Some(id));
                            continue;
                        }
                        Ok(Event::Addresses(hints, ipv6)) => {
                            let Ok(mut core) = thread_core.lock() else {
                                break;
                            };
                            core.node.set_udp_hints(hints);
                            core.node.set_udp_ipv6_hint(ipv6);
                            core.observe_direct(Instant::now());
                            due = Instant::now();
                            continue;
                        }
                        Ok(event) => {
                            let mut next = Some(event);
                            while let Some(event) = next.take() {
                                match event {
                                    Event::Direct(from, data) => batch.push((data, from)),
                                    Event::Packet(data) => batch.push((data.into(), switch_marker)),
                                    other => {
                                        held = Some(other);
                                        break;
                                    }
                                }
                                if batch.len() < BATCH {
                                    next = inbox.try_recv().ok();
                                }
                            }
                        }
                        Err(()) => {}
                    }
                } else if let Some(io) = &io {
                    match tokio::time::timeout(interval, io.recv_from(&mut buffer)).await {
                        Ok(Ok((n, from))) => {
                            batch.push((buffer[..n].to_vec(), from));
                            while batch.len() < BATCH
                                && let Ok((n, from)) = io.try_recv_from(&mut buffer)
                            {
                                batch.push((buffer[..n].to_vec(), from));
                            }
                        }
                        Ok(Err(e))
                            if !matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::Interrupted
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::ConnectionRefused
                                    | std::io::ErrorKind::ConnectionReset
                            ) =>
                        {
                            break;
                        }
                        _ => {}
                    }
                } else {
                    break;
                }
                let Ok(mut core) = thread_core.lock() else {
                    break;
                };
                if !core.authorized() {
                    break;
                }
                let now = Instant::now();
                core.observe_direct(now);
                if let Some(port) = core.paths.as_ref().and_then(|p| p.port.clone()) {
                    for _ in 0..32 {
                        let Some(bytes) = port.try_receive() else {
                            break;
                        };
                        let result = core.node.receive_carried(&bytes, now).and_then(|action| {
                            core.dispatch(
                                action,
                                switch_marker,
                                #[cfg(feature = "psk-gateway")]
                                &mut gateway,
                                now,
                            )
                        });
                        if result.is_err() {
                            core.errors = core.errors.saturating_add(1);
                        }
                    }
                }
                if now >= due {
                    core.probe_routes(now);
                }
                for (data, from) in batch.drain(..) {
                    #[cfg(feature = "psk-gateway")]
                    let res = core.receive(from, &data, &mut gateway, now);
                    #[cfg(not(feature = "psk-gateway"))]
                    let res = core.receive(from, &data, now);
                    if res.is_err() {
                        core.errors = core.errors.saturating_add(1);
                    }
                }
                #[cfg(feature = "psk-gateway")]
                {
                    if let Some(g) = &mut gateway {
                        g.poll(&mut core, now);
                    }
                    if let Some((id, mut local)) = core.shared_service.take() {
                        local.poll(&mut core, now);
                        core.shared_service = Some((id, local));
                    }
                }
                if now >= due {
                    // Monotonic clocks stop while the system sleeps.
                    let slept = wall
                        .elapsed()
                        .unwrap_or_default()
                        .saturating_sub(ticked.elapsed());
                    (ticked, wall) = (Instant::now(), SystemTime::now());
                    if slept > Duration::from_secs(5) {
                        core.node.age_directory(slept, now);
                    }
                    let Core { node, channels, .. } = &mut *core;
                    if let Some(channels) = channels {
                        let _ = channels.meet(node, now);
                    }
                    for datagram in core.node.tick(now) {
                        let _ = core.send(datagram);
                    }
                    core.announce_fences();
                    let away = matches!(
                        core.node.directory_state(now),
                        DirectoryState::Offline { .. }
                    );
                    if std::mem::replace(&mut alone, away) != away {
                        core.announce_route(None);
                    }
                    due = now + INTERVAL;
                }
                if let Some(dev) = device.as_mut() {
                    for _ in 0..32 {
                        match dev.read(&mut buffer) {
                            Ok(Some(n)) => {
                                let _ = core.outbound(dev.layer(), &buffer[..n]);
                            }
                            Ok(None) => break,
                            Err(_) => return,
                        }
                    }
                    while let Some((layer, frame)) = core.inbound.pop_front() {
                        if layer != dev.layer() || dev.write(&frame).is_err() {
                            core.errors = core.errors.saturating_add(1);
                        }
                    }
                }
            }
        });

        Ok(Self {
            core,
            switched,
            task: Some(handle),
            stop,
            options,
            interface,
        })
    }

    /// Announce a deliberate stop to every connected peer.
    pub(super) fn farewell(&self) {
        if let Ok(mut core) = self.core() {
            core.farewell();
        }
    }

    pub(super) fn drain(&self) -> Option<impl Future<Output = ()> + Send + 'static + use<>> {
        Some(self.core().ok()?.channels.as_ref()?.drain())
    }

    fn core(&self) -> Result<std::sync::MutexGuard<'_, Core>> {
        let core = self.core.lock().map_err(|_| Error::State)?;
        // External carriers are driven explicitly. A live UDP port always needs its task.
        if matches!(core.socket, Port::Udp(_)) && self.task.as_ref().is_none_or(|t| t.is_finished())
        {
            return Err(Error::Unavailable);
        }
        if !core.authorized() {
            return Err(Error::State);
        }
        Ok(core)
    }

    pub fn direct_ready(&self) -> Result<bool> {
        Ok(self.core()?.observe_direct(Instant::now()))
    }

    pub fn carrier_bytes(&self) -> Result<CarrierBytes> {
        let core = self.core()?;
        let mut bytes = core.bytes;
        if let Some(channels) = &core.channels {
            bytes.relay_tx = channels.relay_tx.load(Ordering::Relaxed);
        }
        Ok(bytes)
    }

    pub fn replace_members(&self, identity: KeyHandle, contacts: &[Contact]) -> Result<()> {
        let mut core = self.core()?;
        let switch_marker = core.switch_marker;
        let mut mesh_cfg = core.node.config().clone();
        mesh_cfg.relay = true;

        let mut next = contacts.to_vec();
        for contact in &mut next {
            contact.endpoint = Some(switch_marker);
        }
        let roster = Mesh::new(identity.clone(), next, mesh_cfg)?;
        core.channels
            .as_mut()
            .ok_or(Error::State)?
            .update(&identity, contacts)?;

        #[cfg(feature = "psk-gateway")]
        if let Some((id, _)) = &core.shared_service
            && !contacts
                .iter()
                .any(|c| contact_id(c) == Some(*id) && c.access != Access::Packets)
        {
            core.node.share_service_with(None, None)?;
            core.shared_service = None;
        }
        #[cfg(not(feature = "psk-gateway"))]
        let _ = (contact_id, Access::Packets);

        core.node.replace_members(roster)?;
        if let Some(paths) = &mut core.paths {
            let authorized = contacts
                .iter()
                .filter(|c| c.access.service())
                .filter_map(contact_id)
                .collect::<std::collections::BTreeSet<_>>();
            paths.routes.retain(|id, _| authorized.contains(id));
        }
        Ok(())
    }

    pub(super) fn path_usage(&self) -> Result<crate::PathUsage> {
        Ok(self
            .core()?
            .paths
            .as_ref()
            .map(|p| p.routes.usage(p.policy.history_capacity()))
            .unwrap_or_default())
    }
    pub(super) fn set_transport(
        &self,
        port: Option<Arc<dyn DatagramCarrier>>,
        policy: Arc<dyn crate::PathPolicy>,
    ) -> Result<()> {
        let mut core = self.core()?;
        if core.policy != HostPolicy::Standard || !core.node.is_managed() {
            return Err(Error::Denied);
        }
        core.paths = Some(Paths {
            port,
            policy,
            routes: Default::default(),
        });
        Ok(())
    }
    pub(super) fn set_interests(&self, graph: Arc<crate::mesh::Interests>) -> Result<()> {
        self.core()?.node.set_interests(Some(graph))
    }
    pub(super) fn set_on_demand(&self, enabled: bool) -> Result<()> {
        self.core()?.node.set_on_demand(enabled);
        Ok(())
    }
    pub fn peer_status(&self, id: Id) -> Result<Status> {
        let mut core = self.core()?;
        core.node.request_peer(id)?;
        let mut peer = core
            .node
            .peer_status(id, core.now())
            .ok_or(Error::NoRoute)?;
        Self::apply_transport(&core, &mut peer);
        Ok(peer)
    }

    fn apply_transport(core: &Core, peer: &mut Status) {
        if core.channels.is_some() {
            peer.endpoint = None;
            if !core.node.is_managed() {
                peer.relayed = true;
            }
        }
        if core.direct_lost {
            peer.online = false;
            peer.state = leynet_core::mesh::PeerState::Connecting;
        }
    }

    pub fn status(&self) -> Result<(Vec<Status>, u64, u64)> {
        let core = self.core()?;
        let mut peers = core.node.status(core.now());
        for peer in &mut peers {
            Self::apply_transport(&core, peer);
        }
        Ok((peers, core.node.forwarded, core.errors))
    }

    pub fn directory(&self) -> Result<(DirectoryState, Option<Vec<u8>>)> {
        let core = self.core()?;
        let now = core.now();
        Ok((
            core.node.directory_state(now),
            core.node.directory_snapshot(now),
        ))
    }

    pub fn directory_window(&self) -> Result<Duration> {
        Ok(self.core()?.node.directory_window())
    }

    pub fn directory_state(&self) -> Result<DirectoryState> {
        let core = self.core()?;
        Ok(core.node.directory_state(core.now()))
    }

    pub fn nearby(&self, peer: Id, address: Option<SocketAddr>) -> Result<()> {
        self.core()?.node.set_nearby(peer, address)
    }

    pub fn send(&self, layer: Layer, bytes: &[u8]) -> Result<()> {
        self.core()?.outbound(layer, bytes)
    }

    #[cfg(feature = "psk-gateway")]
    pub fn share_udp(&self, target: Option<(Id, u16)>) -> Result<()> {
        let mut core = self.core()?;
        if self.options.gateway.is_some() || target.is_some() && core.shared_service.is_some() {
            return Err(Error::State);
        }
        let max_body = core.max_psk_body;
        let new = match target {
            Some((id, port)) => Some((id, Gateway::lan(([127, 0, 0, 1], port).into(), max_body)?)),
            None => None,
        };
        core.node
            .share_service_with(target.map(|(id, _)| id), None)?;
        core.shared_service = new;
        Ok(())
    }

    #[cfg(feature = "psk-gateway")]
    pub fn attach_service_transport(
        &self,
        id: Id,
        grant: Option<[u8; 16]>,
        transport: Box<dyn ServiceTransport>,
    ) -> Result<()> {
        let mut core = self.core()?;
        if self.options.gateway.is_some() || core.shared_service.is_some() {
            return Err(Error::State);
        }
        let max_body = core.max_psk_body;
        let managed_grant = if core.node.is_managed() {
            grant.map(Zeroizing::new)
        } else {
            None
        };
        core.node.share_service_with(Some(id), managed_grant)?;
        core.shared_service = Some((id, Gateway::transport(transport, max_body)));
        Ok(())
    }

    #[cfg(feature = "psk-gateway")]
    pub fn detach_shared_service(&self) -> Result<()> {
        let mut core = self.core()?;
        core.node.share_service_with(None, None)?;
        core.shared_service = None;
        Ok(())
    }

    #[cfg(feature = "psk-gateway")]
    pub fn set_fleet_service_grant(&self, grant: Option<[u8; 16]>) -> Result<()> {
        self.core()?
            .node
            .set_fleet_service_grant(grant.map(Zeroizing::new));
        Ok(())
    }

    #[cfg(feature = "psk-gateway")]
    pub fn peer_service_grant(&self, id: Id) -> Result<Zeroizing<[u8; 16]>> {
        self.core()?.node.peer_service_grant(id, Instant::now())
    }

    #[cfg(feature = "psk-gateway")]
    pub fn exchange_psk(
        &self,
        id: Id,
        key: &psk_rpc::Key,
        body: &[u8],
        revision: u64,
    ) -> Result<Vec<u8>> {
        let max_body = self.core()?.max_psk_body;
        psk_rpc::exchange(key, body, max_body, |bytes| {
            let expected = psk_rpc::ExpectedReply::for_request(bytes)?;
            let (tx, rx) = mpsc::sync_channel(1);
            {
                let mut core = self.core()?;
                if core.waiting.len() >= core.max_psk_inflight
                    || core.waiting.iter().any(|p| p.expected == expected)
                {
                    return Err(Error::State);
                }
                let now = Instant::now();
                if core.node.peer_path_revision(id) != Some(revision)
                    || !core.node.can_reach_service(id, now)
                {
                    return Err(Error::ServiceUnavailable);
                }
                let packet = core.node.seal_service_request(id, bytes, now)?;
                core.send(packet)?;
                core.waiting.push(PendingPsk {
                    peer: id,
                    revision,
                    expected,
                    reply: tx,
                });
            }
            let reply = rx.recv_timeout(Duration::from_secs(7));
            let mut core = self.core()?;
            core.waiting.retain(|p| p.expected != expected);
            if core.node.peer_path_revision(id) != Some(revision) {
                return Err(Error::ServiceUnavailable);
            }
            reply.map_err(|_| {
                if bytes.get(12) == Some(&0) {
                    Error::ServiceHandshake
                } else {
                    Error::ServiceReply
                }
            })
        })
    }

    pub fn attach(&self, sink: IpSink) -> Result<()> {
        let mut core = self.core()?;
        if !core.policy.permits_ip(true) {
            return Err(Error::Denied);
        }
        if self.interface.is_some() || core.ip_sink.is_some() {
            return Err(Error::State);
        }
        core.inbound.clear();
        core.ip_sink = Some(sink);
        Ok(())
    }

    pub fn receive(&self) -> Result<Option<Packet>> {
        Ok(self.core()?.inbound.pop_front())
    }

    pub fn path_revision(&self, id: Id) -> Result<u64> {
        self.core()?
            .node
            .peer_path_revision(id)
            .ok_or(Error::ServiceUnavailable)
    }

    pub fn grant_app_scope(&self, peer: Id, scope: AppScope) -> Result<()> {
        let mut core = self.core()?;
        core.check_scope(scope)?;
        core.node.grant_app_scope(peer, scope)?;
        for (&(p, s, _), inbox) in &mut core.channel_inboxes {
            if p == peer && s == scope {
                inbox.temporary = false;
            }
        }
        Ok(())
    }

    pub fn revoke_app_scope(&self, peer: Id, scope: AppScope) -> Result<()> {
        let mut core = self.core()?;
        if core.policy != HostPolicy::Standard
            && core.node.has_app_scope(peer, scope)
            && let Some(channels) = &core.channels
        {
            channels.scope_closed.store(true, Ordering::Release);
        }
        core.channel_inboxes
            .retain(|&(p, s, _), _| p != peer || s != scope);
        core.node.revoke_app_scope(peer, scope);
        Ok(())
    }

    pub fn open_channel(
        &self,
        local_id: Id,
        peer: Id,
        scope: AppScope,
        route: Option<(Route, usize)>,
    ) -> Result<ChannelHandle> {
        let signal = Arc::new(tokio::sync::Notify::new());
        let (path_revision, rx, moved) =
            self.core()?
                .register(peer, scope, route, Some(signal.clone()))?;
        Ok(ChannelHandle {
            local_id,
            peer,
            scope,
            route: route.map(|(route, _)| route),
            path_revision,
            signal,
            moved,
            rx,
            core: Arc::downgrade(&self.core),
        })
    }

    pub(crate) fn listen(
        &self,
        scope: AppScope,
        route: Route,
        allowed: Allowed,
    ) -> Result<Doorbell> {
        let mut core = self.core()?;
        core.check_scope(scope)?;
        let key = (scope, route);
        if core.listeners.contains_key(&key) {
            return Err(Error::State);
        }
        core.node.listen_scope(scope, true)?;
        let signal = Arc::new(tokio::sync::Notify::new());
        core.listeners.insert(
            key,
            Listening {
                allowed,
                signal: signal.clone(),
                queue: VecDeque::new(),
                openings: BTreeMap::new(),
            },
        );
        Ok(Doorbell {
            key,
            signal,
            core: Arc::downgrade(&self.core),
        })
    }

    /// The card of a device that may use services.
    pub(crate) fn service_card(&self, id: Id) -> Result<String> {
        let core = self.core()?;
        let access = core.node.peer_access(id).ok_or(Error::NoRoute)?;
        if !access.service() {
            return Err(Error::Denied);
        }
        core.node
            .peer_card(id)
            .map(str::to_owned)
            .ok_or(Error::NoRoute)
    }

    /// The allowed devices that are known here, without waking any of them.
    pub(crate) fn known(&self, allowed: &Allowed) -> Result<Vec<Id>> {
        let core = self.core()?;
        let service = |id: &Id| core.node.peer_access(*id).is_some_and(|a| a.service());
        Ok(match allowed {
            Allowed::Members => core.node.peer_ids().filter(service).collect(),
            Allowed::Only(ids) => ids.iter().copied().filter(service).collect(),
        })
    }

    pub fn open_channel_inbox(
        &self,
        peer: Id,
        scope: AppScope,
    ) -> Result<(u64, mpsc::Receiver<ChannelInbound>)> {
        let (revision, rx, _) = self.core()?.register(peer, scope, None, None)?;
        Ok((revision, rx))
    }
    #[cfg(feature = "simulation")]
    pub(super) fn reset(&self, id: Id) -> Result<()> {
        self.core()?.reset(id, false);
        Ok(())
    }

    pub fn send_channel_frame(
        &self,
        peer: Id,
        scope: AppScope,
        frame: &[u8],
        expected_revision: u64,
    ) -> Result<()> {
        let mut core = self.core()?;
        if core.node.peer_path_revision(peer) != Some(expected_revision) {
            return Err(Error::State);
        }
        let (dgram, _) = core
            .node
            .send_channel_frame(peer, scope, frame, Instant::now())?;
        core.send_traffic(dgram, Traffic::Scope(crate::Priority::Normal))
    }

    pub fn close_channel_inbox(&self, peer: Id, scope: AppScope) {
        if let Ok(mut core) = self.core()
            && core
                .channel_inboxes
                .get(&(peer, scope, None))
                .is_some_and(|i| i.owner.is_none())
        {
            core.channel_inboxes.remove(&(peer, scope, None));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.farewell();
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        if let Ok(mut core) = self.core.lock() {
            core.channel_inboxes.clear();
            for listening in std::mem::take(&mut core.listeners).into_values() {
                listening.signal.notify_one();
            }
            core.channels = None;
            core.ip_sink = None;
            core.inbound.clear();
        }
    }
}

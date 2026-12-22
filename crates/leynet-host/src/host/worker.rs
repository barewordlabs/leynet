//! Background peer I/O worker driving `leynet_core::mesh::Mesh`, optional
//! `/v1/meet` channels, pluggable `PacketDevice` / `attach_ip`, `LNC1` channel
//! inboxes, and optional `LNS1` PSK service gateway forwarding.

use std::collections::{BTreeMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use leynet_core::channel::AppScope;
use leynet_core::identity::{Id, Identity};
use leynet_core::mesh::{
    Access, Action, Contact, DATAGRAM, Datagram, Layer, Mesh, Status, contact_id,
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
const MAX_QUEUE: usize = 64;
const MAX_CHANNEL_INBOXES: usize = 16;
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
    path_revision: u64,
    rx: mpsc::Receiver<ChannelInbound>,
    core: std::sync::Weak<Mutex<Core>>,
}

impl ChannelHandle {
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
        let handle = self.core.upgrade().ok_or(Error::State)?;
        let mut core = handle.lock().map_err(|_| Error::State)?;
        if !core.authorized() || core.node.peer_path_revision(self.peer) != Some(self.path_revision)
        {
            return Err(Error::State);
        }
        let (dgram, _) =
            core.node
                .send_channel_frame(self.peer, self.scope, frame, Instant::now())?;
        core.send_traffic(dgram, Traffic::Scope)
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
        if !core.authorized()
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
        {
            core.channel_inboxes.remove(&(self.peer, self.scope));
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

struct Core {
    stop: Arc<AtomicBool>,
    policy: HostPolicy,
    direct_established: bool,
    direct_lost: bool,
    network: Network,
    bytes: CarrierBytes,
    node: Mesh,
    socket: UdpSocket,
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
    channel_inboxes: BTreeMap<(Id, AppScope), (u64, mpsc::SyncSender<ChannelInbound>)>,
}

impl Core {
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
        if !matches!(self.socket.send_to(&bytes, to), Ok(n) if n == bytes.len()) {
            self.errors = self.errors.saturating_add(1);
            return Err(Error::Unavailable);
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
        let now = Instant::now();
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
        match self.node.receive(from, data, now)? {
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
                if let Some((_, tx)) = self.channel_inboxes.get(&(from, scope))
                    && tx
                        .try_send(ChannelInbound::Frame {
                            path_revision,
                            body,
                        })
                        .is_err()
                {
                    self.errors = self.errors.saturating_add(1);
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
    thread: Option<thread::JoinHandle<()>>,
    switched: bool,
    pub interface: Option<String>,
    pub options: Options,
}

impl Worker {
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
        let (max_psk_body, max_psk_inflight) = (config.max_psk_body, config.max_psk_inflight);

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
        io.set_read_timeout(Some(Duration::from_millis(if interface.is_some() {
            5
        } else if has_gateway {
            30
        } else {
            160
        })))?;

        let switched = transport.is_some();
        let switch_marker = node.config().port_plan.switch_marker();
        let (channels, inbox) = transport.map_or((None, None), |(c, rx)| (Some(c), Some(rx)));
        if node.is_managed()
            && let Some(channels) = &channels
        {
            channels.direct(socket.try_clone()?)?;
        }

        let core = Arc::new(Mutex::new(Core {
            policy: config.policy,
            direct_established: false,
            direct_lost: false,
            network,
            stop: stop.clone(),
            bytes: CarrierBytes::default(),
            node,
            socket,
            switch_marker,
            channels,
            inbound: VecDeque::new(),
            ip_sink: None,
            errors: 0,
            #[cfg(feature = "psk-gateway")]
            max_psk_body,
            #[cfg(feature = "psk-gateway")]
            max_psk_inflight,
            #[cfg(feature = "psk-gateway")]
            shared_service: None,
            #[cfg(feature = "psk-gateway")]
            waiting: Vec::new(),
            channel_inboxes: BTreeMap::new(),
        }));

        let thread_core = Arc::clone(&core);
        let interface_enabled = interface.is_some();
        let handle = thread::Builder::new()
            .name("leynet-worker".into())
            .spawn(move || {
                let mut due = Instant::now();
                let mut buffer = [0u8; DATAGRAM + 1];
                while !cancel.load(Ordering::Acquire) {
                    let received = if let Some(inbox) = &inbox {
                        match inbox.recv_timeout(Duration::from_millis(if interface_enabled {
                            5
                        } else {
                            25
                        })) {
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
                                core.node.reset_peer_path(id);
                                let Core {
                                    node,
                                    #[cfg(feature = "psk-gateway")]
                                    waiting,
                                    channel_inboxes,
                                    ..
                                } = &mut *core;
                                #[cfg(feature = "psk-gateway")]
                                waiting.retain(|p| {
                                    node.peer_path_revision(p.peer) == Some(p.revision)
                                });
                                for (&(peer, _), (bound_rev, tx)) in channel_inboxes.iter() {
                                    let current_rev = node.peer_path_revision(peer);
                                    if peer == id || current_rev != Some(*bound_rev) {
                                        let _ = tx.try_send(ChannelInbound::PathReset {
                                            new_revision: current_rev,
                                        });
                                    }
                                }
                                due = Instant::now();
                                continue;
                            }
                            Ok(Event::Addresses(hints)) => {
                                let Ok(mut core) = thread_core.lock() else {
                                    break;
                                };
                                core.node.set_udp_hints(hints);
                                core.observe_direct(Instant::now());
                                due = Instant::now();
                                continue;
                            }
                            Ok(Event::Direct(from, data)) if data.len() <= DATAGRAM => {
                                buffer[..data.len()].copy_from_slice(&data);
                                Ok((data.len(), from))
                            }
                            Ok(Event::Packet(data)) if data.len() <= buffer.len() => {
                                buffer[..data.len()].copy_from_slice(&data);
                                Ok((data.len(), switch_marker))
                            }
                            Ok(_) => continue,
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                Err(std::io::ErrorKind::TimedOut.into())
                            }
                            Err(_) => break,
                        }
                    } else {
                        io.recv_from(&mut buffer)
                    };
                    let Ok(mut core) = thread_core.lock() else {
                        break;
                    };
                    if !core.authorized() {
                        break;
                    }
                    let now = Instant::now();
                    core.observe_direct(now);
                    match received {
                        Ok((n, from)) => {
                            #[cfg(feature = "psk-gateway")]
                            let res = core.receive(from, &buffer[..n], &mut gateway, now);
                            #[cfg(not(feature = "psk-gateway"))]
                            let res = core.receive(from, &buffer[..n], now);
                            if res.is_err() {
                                core.errors = core.errors.saturating_add(1);
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::Interrupted
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::ConnectionRefused
                            ) => {}
                        Err(_) => break,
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
                        for datagram in core.node.tick(now) {
                            let _ = core.send(datagram);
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
            })?;

        Ok(Self {
            core,
            switched,
            thread: Some(handle),
            stop,
            options,
            interface,
        })
    }

    fn core(&self) -> Result<std::sync::MutexGuard<'_, Core>> {
        if self.thread.as_ref().is_none_or(|t| t.is_finished()) {
            return Err(Error::Unavailable);
        }
        let core = self.core.lock().map_err(|_| Error::State)?;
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

    pub fn replace_members(&self, identity: Identity, contacts: &[Contact]) -> Result<()> {
        let mut core = self.core()?;
        let switch_marker = core.switch_marker;
        let mut mesh_cfg = core.node.config().clone();
        mesh_cfg.relay = true;

        let mut next = contacts.to_vec();
        for contact in &mut next {
            contact.endpoint = Some(switch_marker);
        }
        let roster = Mesh::new(
            Identity::from_secret(*identity.storage_key())?,
            next,
            mesh_cfg,
        )?;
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

        core.node.replace_members(roster)
    }

    pub fn status(&self) -> Result<(Vec<Status>, u64, u64)> {
        let core = self.core()?;
        let mut peers = core.node.status(Instant::now());
        if core.channels.is_some() {
            for peer in &mut peers {
                peer.endpoint = None;
                if !core.node.is_managed() {
                    peer.relayed = true;
                }
            }
        }
        if core.direct_lost {
            for peer in &mut peers {
                peer.online = false;
            }
        }
        Ok((peers, core.node.forwarded, core.errors))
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
        core.node.grant_app_scope(peer, scope)
    }

    pub fn revoke_app_scope(&self, peer: Id, scope: AppScope) -> Result<()> {
        let mut core = self.core()?;
        if core.policy != HostPolicy::Standard
            && core.node.has_app_scope(peer, scope)
            && let Some(channels) = &core.channels
        {
            channels.scope_closed.store(true, Ordering::Release);
        }
        core.channel_inboxes.remove(&(peer, scope));
        core.node.revoke_app_scope(peer, scope);
        Ok(())
    }

    pub fn open_channel(&self, local_id: Id, peer: Id, scope: AppScope) -> Result<ChannelHandle> {
        let mut core = self.core()?;
        core.check_scope(scope)?;
        core.node.grant_app_scope(peer, scope)?;
        let path_revision = core
            .node
            .peer_path_revision(peer)
            .ok_or(Error::ServiceUnavailable)?;
        let key = (peer, scope);
        if core.channel_inboxes.len() >= MAX_CHANNEL_INBOXES
            && !core.channel_inboxes.contains_key(&key)
        {
            return Err(Error::Capacity);
        }
        let (tx, rx) = mpsc::sync_channel(CHANNEL_INBOX_CAP);
        core.channel_inboxes.insert(key, (path_revision, tx));
        Ok(ChannelHandle {
            local_id,
            peer,
            scope,
            path_revision,
            rx,
            core: Arc::downgrade(&self.core),
        })
    }

    pub fn open_channel_inbox(
        &self,
        peer: Id,
        scope: AppScope,
    ) -> Result<(u64, mpsc::Receiver<ChannelInbound>)> {
        let mut core = self.core()?;
        core.check_scope(scope)?;
        let revision = core
            .node
            .peer_path_revision(peer)
            .ok_or(Error::ServiceUnavailable)?;
        let key = (peer, scope);
        if core.channel_inboxes.len() >= MAX_CHANNEL_INBOXES
            && !core.channel_inboxes.contains_key(&key)
        {
            return Err(Error::Capacity);
        }
        let (tx, rx) = mpsc::sync_channel(CHANNEL_INBOX_CAP);
        core.channel_inboxes.insert(key, (revision, tx));
        Ok((revision, rx))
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
        core.send_traffic(dgram, Traffic::Scope)
    }

    pub fn close_channel_inbox(&self, peer: Id, scope: AppScope) {
        if let Ok(mut core) = self.core() {
            core.channel_inboxes.remove(&(peer, scope));
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut core) = self.core.lock() {
            core.channel_inboxes.clear();
            core.channels = None;
            core.ip_sink = None;
            core.inbound.clear();
        }
    }
}

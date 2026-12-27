//! Background peer I/O worker driving `leynet_core::mesh::Mesh`, optional
//! `/v1/meet` channels, pluggable `PacketDevice` / `attach_ip`, `LNC1` channel
//! inboxes, and optional `LNS1` PSK service gateway forwarding.

use std::collections::{BTreeMap, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Poll;

use std::time::{Duration, Instant, SystemTime};

use leynet_core::channel::{
    AppScope,
    routed::{self, Route},
};
use leynet_core::identity::{Id, KeyHandle};
use leynet_core::mesh::{
    Access, ChannelRoute, Contact, DATAGRAM, Datagram, DirectoryState, Layer, Mesh, ReceivedAction,
    Status, contact_id,
};
#[cfg(feature = "psk-gateway")]
use leynet_core::psk_rpc;
use leynet_core::{Error, Result};
#[cfg(feature = "psk-gateway")]
use zeroize::Zeroizing;

use super::channels::{Arrivals, Channels, Event, Inbox, Traffic};
use super::{CarrierBytes, HostConfig, HostPolicy, Options};
use crate::network::{Network, Trouble};
use crate::platform::PacketDevice;
#[cfg(feature = "psk-gateway")]
use crate::platform::ServiceTransport;
use crate::waiting::Mutex;

const INTERVAL: Duration = Duration::from_millis(200);
const BATCH: usize = 64;
const MAX_QUEUE: usize = 64;
const MAX_CHANNEL_INBOXES: usize = 256;
/// A browser behind a proxy opens dozens of connections to one device.
const MAX_PEER_INBOXES: usize = 96;
type InboxKey = (Id, AppScope, Option<Route>);
const CHANNEL_INBOX_CAP: usize = 64;

type Packet = (Layer, Vec<u8>);
pub(super) type IpSink = Box<dyn Fn(&[u8]) -> bool + Send>;

mod channels;
mod core;
#[cfg(feature = "psk-gateway")]
mod gateway;

pub(crate) use channels::{Allowed, Doorbell};
pub use channels::{ChannelHandle, ChannelInbound};
use channels::{ChannelInbox, Consumer, Listening, Opening, SPENT};
pub use core::DatagramCarrier;
use core::{Core, Paths, Port};
#[cfg(feature = "psk-gateway")]
use gateway::{Gateway, PendingPsk};

/// The receiving side of the port, where the task has no inbox. It is shared with
/// the worker, which closes it at once, while an aborted task only ends later.
struct Inlet(Mutex<Option<tokio::net::UdpSocket>>);

impl Inlet {
    async fn recv_from(&self, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        std::future::poll_fn(|cx| {
            self.with(|socket| {
                let mut read = tokio::io::ReadBuf::new(buffer);
                let from = std::task::ready!(socket.poll_recv_from(cx, &mut read));
                Poll::Ready(from.map(|from| (read.filled().len(), from)))
            })
            .unwrap_or_else(|| Poll::Ready(Err(std::io::ErrorKind::NotConnected.into())))
        })
        .await
    }

    fn try_recv_from(&self, buffer: &mut [u8]) -> Option<(usize, SocketAddr)> {
        self.with(|socket| socket.try_recv_from(buffer).ok())?
    }

    fn with<T>(&self, run: impl FnOnce(&tokio::net::UdpSocket) -> T) -> Option<T> {
        self.0.lock().ok()?.as_ref().map(run)
    }

    fn close(&self) {
        if let Ok(mut socket) = self.0.lock() {
            *socket = None;
        }
    }
}

pub(super) struct Worker {
    core: Arc<Mutex<Core>>,
    inlet: Arc<Inlet>,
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
            inlet: Arc::new(Inlet(Mutex::new(None))),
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
                // A device that cannot be reached must not hold up the others.
                if core.send(datagram).is_err() {
                    core.errors = core.errors.saturating_add(1);
                }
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

        let device: Option<Box<dyn PacketDevice>> = match (custom_device, options.layer) {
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

        let stop = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&stop);
        let runtime = crate::meeting::data::runtime()?;
        // This also applies to every copy of the socket.
        socket.set_nonblocking(true)?;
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
        let io = if switched {
            None
        } else {
            let _enter = runtime.enter();
            Some(tokio::net::UdpSocket::from_std(socket.try_clone()?)?)
        };
        let inlet = Arc::new(Inlet(Mutex::new(io)));

        let mut core = Core::new(node, Port::Udp(Arc::new(socket)), channels, config, &stop);
        core.ipv6 = ipv6.map(Arc::new);
        core.device = device;
        let core = Arc::new(Mutex::new(core));

        let thread_core = Arc::clone(&core);
        let interface_enabled = interface.is_some();
        let io = Arc::clone(&inlet);
        let handle = runtime.spawn(async move {
            let mut due = Instant::now();
            let mut buffer = [0u8; DATAGRAM + 1];
            // Handle everything that already arrived under one lock. Resets stay
            // ordered with the packets around them.
            let mut batch: Vec<(SocketAddr, bytes::Bytes)> = Vec::with_capacity(BATCH);
            let mut arrivals = Arrivals::default();
            let mut trouble = Trouble::default();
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
                                    Event::Direct(from, data) => batch.push((from, data)),
                                    Event::Packet(data) => batch.push((switch_marker, data)),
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
                } else {
                    match tokio::time::timeout(interval, io.recv_from(&mut buffer)).await {
                        Ok(Ok((n, from))) => {
                            trouble.over();
                            batch.push((from, arrivals.keep(&buffer[..n])));
                            while batch.len() < BATCH
                                && let Some((n, from)) = io.try_recv_from(&mut buffer)
                            {
                                batch.push((from, arrivals.keep(&buffer[..n])));
                            }
                        }
                        // Interface transitions can surface transient socket errors
                        // (e.g. ENETUNREACH/EHOSTUNREACH); back off instead of killing
                        // the worker permanently.
                        Ok(Err(e)) => {
                            if trouble.pause(&e) {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                        }
                        Err(_) => {}
                    }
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
                        let result = core.receive_carried(
                            &bytes,
                            #[cfg(feature = "psk-gateway")]
                            &mut gateway,
                            now,
                        );
                        if result.is_err() {
                            core.errors = core.errors.saturating_add(1);
                        }
                    }
                }
                if now >= due {
                    core.probe_routes(now);
                }
                for (from, data) in batch.drain(..) {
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
                    let Core {
                        node,
                        channels,
                        channel_inboxes,
                        ..
                    } = &mut *core;
                    if let Some(channels) = channels {
                        let used = |peer| channel_inboxes.keys().any(|(id, ..)| *id == peer);
                        let _ = channels.meet(node, now, used);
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
                if let Some(mut dev) = core.device.take() {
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
                    core.device = Some(dev);
                }
            }
        });

        Ok(Self {
            core,
            inlet,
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

    /// Wait for the router to close the port, if one was opened.
    pub(super) fn unmap(&self) -> Option<tokio::task::JoinHandle<()>> {
        let mut core = self.core.lock().ok()?;
        let channels = core.channels.as_mut().filter(|c| c.port_mapping)?;
        channels.end_direct()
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
    /// Loses every channel without a goodbye, as a restart does.
    #[cfg(test)]
    pub(crate) fn lose_channels(&self) -> Result<()> {
        let mut core = self.core()?;
        for (peer, scope, _) in std::mem::take(&mut core.channel_inboxes).into_keys() {
            core.node.revoke_app_scope(peer, scope);
        }
        Ok(())
    }
    /// From now on nothing can be sent over a direct path.
    #[cfg(test)]
    pub(crate) fn break_direct(&self) -> Result<()> {
        // This socket has no way to any other computer.
        let nowhere = Arc::new(UdpSocket::bind("[::1]:0")?);
        let mut core = self.core()?;
        core.socket = Port::Udp(nowhere);
        core.ipv6 = None;
        Ok(())
    }
    pub(crate) fn online_revision(&self, id: Id) -> Result<Option<u64>> {
        let core = self.core()?;
        Ok(core
            .node
            .online_revision(id, core.now())
            .filter(|_| !core.direct_lost))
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

    pub fn meeting_refusal(&self) -> Result<Option<super::MeetingRefusal>> {
        let core = self.core()?;
        Ok(core.channels.as_ref().and_then(Channels::refusal))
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
        let Consumer {
            revision: path_revision,
            rx,
            moved,
            spent,
        } = self
            .core()?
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
            refused: Default::default(),
            spent,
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
        let Consumer { revision, rx, .. } = self.core()?.register(peer, scope, None, None)?;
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
        // The port and the interface are free for the next worker once this
        // returns, on whatever thread, and without waiting for the task.
        self.inlet.close();
        let mut released = None;
        if let Ok(mut core) = self.core.lock() {
            core.channel_inboxes.clear();
            for listening in std::mem::take(&mut core.listeners).into_values() {
                listening.signal.notify_one();
            }
            core.channels = None;
            core.ip_sink = None;
            core.inbound.clear();
            core.ipv6 = None;
            let socket = std::mem::replace(&mut core.socket, Port::Closed);
            released = Some((socket, core.device.take()));
        }
        if let Some((Port::Udp(socket), _)) = &released {
            // Another thread can be in the middle of sending a packet. That takes
            // microseconds, and nothing in it waits for this thread.
            for _ in 0..10_000 {
                if Arc::strong_count(socket) == 1 {
                    break;
                }
                std::thread::yield_now();
            }
        }
    }
}

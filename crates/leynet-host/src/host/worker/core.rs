//! Core worker state machine, datagram carrier trait, and path selection.

use super::*;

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

pub(super) enum Port {
    Udp(Arc<UdpSocket>),
    External(Arc<dyn DatagramCarrier>),
    /// The worker has stopped.
    Closed,
}

pub(super) struct Core {
    pub(super) stop: Arc<AtomicBool>,
    pub(super) policy: HostPolicy,
    pub(super) direct_established: bool,
    pub(super) direct_lost: bool,
    pub(super) network: Network,
    pub(super) bytes: CarrierBytes,
    pub(super) node: Mesh,
    pub(super) paths: Option<Paths>,
    pub(super) socket: Port,
    // For managed direct paths. The socket above serves IPv4.
    pub(super) ipv6: Option<Arc<UdpSocket>>,
    pub(super) switch_marker: SocketAddr,
    pub(super) channels: Option<Channels>,
    pub(super) device: Option<Box<dyn PacketDevice>>,
    pub(super) inbound: VecDeque<Packet>,
    pub(super) ip_sink: Option<IpSink>,
    pub(super) errors: u64,
    #[cfg(feature = "psk-gateway")]
    pub(super) max_psk_body: usize,
    #[cfg(feature = "psk-gateway")]
    pub(super) max_psk_inflight: usize,
    #[cfg(feature = "psk-gateway")]
    pub(super) shared_service: Option<(Id, Gateway)>,
    #[cfg(feature = "psk-gateway")]
    pub(super) waiting: Vec<PendingPsk>,
    pub(super) channel_inboxes: BTreeMap<InboxKey, ChannelInbox>,
    pub(super) listeners: BTreeMap<(AppScope, Route), Listening>,
    pub(super) tx_buf: Box<[u8; DATAGRAM]>,
    // The payload of the packet in hand.
    body: Vec<u8>,
}

pub(super) struct Paths {
    pub(super) port: Option<Arc<dyn DatagramCarrier>>,
    pub(super) policy: Arc<dyn crate::PathPolicy>,
    pub(super) routes: crate::multipath::PathTable<RouteHistory>,
}
pub(super) struct RouteHistory {
    pub(super) active: Instant,
    pub(super) sampled: Option<Instant>,
    pub(super) selected: usize,
    pub(super) links: [crate::multipath::Monitor; 3],
    pub(super) carrier_retry: Option<Instant>,
    pub(super) refusals: u8,
}
impl Paths {
    pub(super) fn choose(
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
    pub(super) fn probe_routes(&mut self, now: Instant) {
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
    pub(super) fn reset(&mut self, id: Id, meeting: bool) {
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
    pub(super) fn announce_fences(&mut self) {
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
    pub(super) fn announce_route(&self, peer: Option<Id>) {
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
    pub(super) fn farewell(&mut self) {
        let now = self.now();
        for datagram in self.node.farewell(now) {
            let _ = self.send(datagram);
        }
    }
    pub(super) fn register(
        &mut self,
        peer: Id,
        scope: AppScope,
        // With the number of frames to hold for a slow consumer.
        route: Option<(Route, usize)>,
        owner: Option<Arc<tokio::sync::Notify>>,
    ) -> Result<Consumer> {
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
        let (spend, spent) = mpsc::sync_channel(SPENT);
        let inbox = ChannelInbox {
            revision,
            tx,
            owner,
            moved: moved.clone(),
            fenced: false,
            temporary,
            spent,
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
        Ok(Consumer {
            revision,
            rx,
            moved,
            spent: spend,
        })
    }

    pub(super) fn new(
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
            device: None,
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
            tx_buf: Box::new([0u8; DATAGRAM]),
            body: Vec::new(),
        }
    }
    pub(super) fn now(&self) -> Instant {
        match self.socket {
            Port::Udp(_) | Port::Closed => Instant::now(),
            Port::External(_) => tokio::time::Instant::now().into_std(),
        }
    }

    // Once a direct-only session loses its path, a fresh worker is required.
    // Keep counters available to the caller after the cutoff.
    pub(super) fn observe_direct(&mut self, now: Instant) -> bool {
        let ready = self.node.pair_direct_ready(now);
        if !self.policy.permits_ip(false) && self.direct_established && !ready {
            self.direct_lost = true;
            self.inbound.clear();
        }
        self.direct_established |= ready;
        ready && !self.direct_lost
    }

    pub(super) fn check_scope(&self, scope: AppScope) -> Result<()> {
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

    pub(super) fn authorized(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
            && self.network.valid()
            && self.channels.as_ref().is_none_or(|c| c.fence.valid())
    }

    pub(super) fn send(&mut self, datagram: Datagram) -> Result<()> {
        self.send_traffic(datagram, Traffic::Control)
    }

    pub(super) fn direct_udp_for(&self, to: SocketAddr) -> Option<Arc<UdpSocket>> {
        if self.channels.is_some() && to == self.switch_marker {
            return None;
        }
        match &self.socket {
            Port::Udp(socket) => Some(match &self.ipv6 {
                Some(ipv6) if to.is_ipv6() => Arc::clone(ipv6),
                _ => Arc::clone(socket),
            }),
            Port::External(_) | Port::Closed => None,
        }
    }

    pub(super) fn send_tx_buf(
        &mut self,
        to: SocketAddr,
        len: usize,
        traffic: Traffic,
    ) -> Result<()> {
        if !self.authorized() {
            return Err(Error::State);
        }
        let bytes = &self.tx_buf[..len];
        if let Some(channels) = &self.channels
            && to == self.switch_marker
        {
            return channels.send(bytes.to_vec(), traffic);
        }
        match &self.socket {
            Port::Udp(socket) => {
                let socket = match &self.ipv6 {
                    Some(ipv6) if to.is_ipv6() => ipv6,
                    _ => socket,
                };
                if !matches!(socket.send_to(bytes, to), Ok(n) if n == bytes.len()) {
                    self.errors = self.errors.saturating_add(1);
                    return Err(Error::Unavailable);
                }
            }
            Port::External(port) => port.try_send(to, bytes.to_vec())?,
            Port::Closed => return Err(Error::State),
        }
        if let Traffic::Ip(n) = traffic {
            self.bytes.direct_tx = self.bytes.direct_tx.saturating_add(n);
        }
        Ok(())
    }

    pub(super) fn send_traffic(
        &mut self,
        Datagram(to, bytes): Datagram,
        traffic: Traffic,
    ) -> Result<()> {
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
            Port::Closed => return Err(Error::State),
        }
        if let Traffic::Ip(n) = traffic {
            self.bytes.direct_tx = self.bytes.direct_tx.saturating_add(n);
        }
        Ok(())
    }

    pub(super) fn outbound(&mut self, layer: Layer, packet: &[u8]) -> Result<()> {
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

    pub(super) fn receive(
        &mut self,
        from: SocketAddr,
        data: &[u8],
        #[cfg(feature = "psk-gateway")] gateway: &mut Option<Gateway>,
        now: Instant,
    ) -> Result<()> {
        let mut body = std::mem::take(&mut self.body);
        let result = self
            .node
            .receive_into(from, data, now, &mut body)
            .and_then(|action| {
                self.dispatch(
                    action,
                    &mut body,
                    from,
                    #[cfg(feature = "psk-gateway")]
                    gateway,
                    now,
                )
            });
        self.body = body;
        result
    }

    /// Like [`Self::receive`], for a packet from an application's carrier.
    pub(super) fn receive_carried(
        &mut self,
        data: &[u8],
        #[cfg(feature = "psk-gateway")] gateway: &mut Option<Gateway>,
        now: Instant,
    ) -> Result<()> {
        let mut body = std::mem::take(&mut self.body);
        let marker = self.switch_marker;
        let result = self
            .node
            .receive_carried_into(data, now, &mut body)
            .and_then(|action| {
                self.dispatch(
                    action,
                    &mut body,
                    marker,
                    #[cfg(feature = "psk-gateway")]
                    gateway,
                    now,
                )
            });
        self.body = body;
        result
    }

    /// Acts on a packet. Takes the payload out of `body` where it is kept.
    fn dispatch(
        &mut self,
        action: ReceivedAction,
        body: &mut Vec<u8>,
        from: SocketAddr,
        #[cfg(feature = "psk-gateway")] gateway: &mut Option<Gateway>,
        now: Instant,
    ) -> Result<()> {
        match action {
            ReceivedAction::PathSample { peer, token } => {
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
            ReceivedAction::Send(packet) => self.send(packet)?,
            ReceivedAction::Introduce(a, b) => {
                self.send(a)?;
                self.send(b)?;
            }
            ReceivedAction::Frame(layer) => {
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
                    *counter = counter.saturating_add(body.len() as u64);
                }
                if let Some(sink) = self.ip_sink.as_ref() {
                    if layer != Layer::Ip || !sink(body) {
                        return Err(Error::Denied);
                    }
                    return Ok(());
                }
                if self.inbound.len() == MAX_QUEUE {
                    self.inbound.pop_front();
                    self.errors = self.errors.saturating_add(1);
                }
                self.inbound.push_back((layer, std::mem::take(body)));
            }
            #[cfg(feature = "psk-gateway")]
            ReceivedAction::Service { from, reply: false } => {
                if !self.authorized() {
                    return Err(Error::State);
                }
                if let Some((owner, local)) = &mut self.shared_service {
                    if from != *owner {
                        return Err(Error::Denied);
                    }
                    local.send(from, body, now)?;
                } else {
                    gateway
                        .as_mut()
                        .ok_or(Error::Denied)?
                        .send(from, body, now)?;
                }
            }
            #[cfg(feature = "psk-gateway")]
            ReceivedAction::Service { from, reply: true } => {
                if let Some(p) = self
                    .waiting
                    .iter()
                    .find(|p| p.peer == from && p.expected.matches(body))
                {
                    let _ = p.reply.try_send(std::mem::take(body));
                }
            }
            #[cfg(not(feature = "psk-gateway"))]
            ReceivedAction::Service { .. } => {
                return Err(Error::Denied);
            }
            ReceivedAction::Channel {
                from,
                scope,
                path_revision,
            } => {
                let (route, opens, unknown) = if body.starts_with(routed::PREFIX) {
                    let packet = routed::Packet::decode(body)?;
                    let inbox = (from, scope, Some(packet.route));
                    let lost = !self.channel_inboxes.contains_key(&inbox);
                    let unknown = lost.then(|| packet.unknown()).flatten();
                    (Some(packet.route), packet.opens(), unknown)
                } else {
                    (None, false, None)
                };
                if let Some(inbox) = self.channel_inboxes.get(&(from, scope, route)) {
                    let spare = inbox.spent.try_recv().unwrap_or_default();
                    let body = std::mem::replace(body, spare);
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
                    (opening.revision, opening.body, opening.at) =
                        (path_revision, std::mem::take(body), now);
                    if !std::mem::replace(&mut opening.queued, true) {
                        listening.queue.push_back(from);
                        listening.signal.notify_one();
                    }
                } else if let Some(unknown) = unknown {
                    // Otherwise the peer repeats itself until it gives up. Who
                    // could not open this channel learns nothing.
                    let granted = self.node.has_app_scope(from, scope);
                    let admitted = self.node.peer_access(from).is_some_and(|a| a.service())
                        && route
                            .and_then(|route| self.listeners.get(&(scope, route)))
                            .is_some_and(|listening| listening.allowed.admits(from));
                    if !granted && !admitted {
                        return Ok(());
                    }
                    if !granted {
                        self.node.grant_app_scope(from, scope)?;
                    }
                    let sealed = self.node.send_channel_frame_into(
                        from,
                        scope,
                        &unknown,
                        now,
                        &mut self.tx_buf,
                    );
                    if !granted {
                        self.node.revoke_app_scope(from, scope);
                    }
                    let (to, _, len) = sealed?;
                    self.send_tx_buf(to, len, Traffic::Protocol)?;
                }
            }
            ReceivedAction::None => {}
        }
        Ok(())
    }
}

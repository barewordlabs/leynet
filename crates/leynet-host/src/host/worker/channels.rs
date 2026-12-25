//! `LNC1` channel handle, inbox, and listener doorbell state.

use std::cell::Cell;

use super::*;

#[derive(Debug, Clone)]
pub enum ChannelInbound {
    Frame { path_revision: u64, body: Vec<u8> },
    PathReset { new_revision: Option<u64> },
}

/// Owned, auto-cleaning, `path_revision`-fenced handle to one active `LNC1`
/// peer channel. Does not hold [`crate::Host`] locked while exchanging frames.
pub struct ChannelHandle {
    pub(super) local_id: Id,
    pub(super) peer: Id,
    pub(super) scope: AppScope,
    pub(super) route: Option<Route>,
    pub(super) path_revision: u64,
    pub(super) rx: mpsc::Receiver<ChannelInbound>,
    // Taken from the inbox when the path had just changed.
    pub(super) refused: Cell<Option<ChannelInbound>>,
    pub(crate) signal: Arc<tokio::sync::Notify>,
    pub(super) moved: Arc<AtomicBool>,
    pub(super) spent: mpsc::SyncSender<Vec<u8>>,
    pub(super) core: std::sync::Weak<Mutex<Core>>,
}

/// How many processed buffers wait for the next frames of a channel.
pub(super) const SPENT: usize = 64;

/// A received frame. Its buffer returns to the inbox after use.
pub(crate) struct Body<'a>(Vec<u8>, &'a mpsc::SyncSender<Vec<u8>>);
impl std::ops::Deref for Body<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for Body<'_> {
    fn drop(&mut self) {
        let _ = self.1.try_send(std::mem::take(&mut self.0));
    }
}

/// The receiving end of a new inbox.
pub(super) struct Consumer {
    pub(super) revision: u64,
    pub(super) rx: mpsc::Receiver<ChannelInbound>,
    pub(super) moved: Arc<AtomicBool>,
    pub(super) spent: mpsc::SyncSender<Vec<u8>>,
}

pub(super) struct ChannelInbox {
    pub(super) revision: u64,
    pub(super) tx: mpsc::SyncSender<ChannelInbound>,
    pub(super) owner: Option<Arc<tokio::sync::Notify>>,
    // The route to this peer changed without ending the session.
    pub(super) moved: Arc<AtomicBool>,
    // A path reset was already announced to this consumer.
    pub(super) fenced: bool,
    pub(super) temporary: bool,
    pub(super) spent: mpsc::Receiver<Vec<u8>>,
}

impl ChannelInbox {
    pub(super) fn push(&self, event: ChannelInbound) -> bool {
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
    pub(super) fn admits(&self, id: Id) -> bool {
        match self {
            Self::Members => true,
            Self::Only(ids) => ids.contains(&id),
        }
    }
}

/// A peer's first frame. Openers repeat it every 250 ms.
pub(super) struct Opening {
    pub(super) revision: u64,
    pub(super) body: Vec<u8>,
    pub(super) at: Instant,
    pub(super) queued: bool,
}
/// A name that this host accepts channels for. Waiting costs no channel: one is
/// opened for a peer only when its first frame arrives.
pub(super) struct Listening {
    pub(super) allowed: Allowed,
    pub(super) signal: Arc<tokio::sync::Notify>,
    pub(super) queue: VecDeque<Id>,
    pub(super) openings: BTreeMap<Id, Opening>,
}
const OPENING_LIFE: Duration = Duration::from_secs(2);

/// Reports peers that open the name it was created for.
pub(crate) struct Doorbell {
    pub(super) key: (AppScope, Route),
    pub(super) signal: Arc<tokio::sync::Notify>,
    pub(super) core: std::sync::Weak<Mutex<Core>>,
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

    pub(crate) fn body(&self, frame: Vec<u8>) -> Body<'_> {
        Body(frame, &self.spent)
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
        // Prefer an active direct/bilateral meeting room for this peer (used when
        // the owner is offline) and fall back to the owner relay leg.
        channels.drain_leg(self.peer).or_else(|| {
            status
                .via
                .as_deref()
                .and_then(|owner| Id::parse(owner).ok())
                .and_then(|owner| channels.drain_leg(owner))
        })
    }

    pub(crate) fn send_prioritized(
        &self,
        frame: &[u8],
        priority: Option<crate::Priority>,
    ) -> Result<()> {
        let mut wire_buf = [0u8; DATAGRAM];
        self.send_prioritized_into(frame, priority, &mut wire_buf)
    }

    pub(crate) fn send_prioritized_into(
        &self,
        frame: &[u8],
        priority: Option<crate::Priority>,
        wire_buf: &mut [u8; DATAGRAM],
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
            if route == ChannelRoute::Automatic {
                let (addr, len) = match core
                    .node
                    .send_channel_frame_into(self.peer, self.scope, frame, now, wire_buf)
                {
                    Ok((addr, _, len)) => (addr, len),
                    Err(Error::Unavailable) => continue,
                    Err(e) => return Err(e),
                };
                if let Some(udp) = core.direct_udp_for(addr) {
                    // Release the Core mutex before the kernel send_to syscall so
                    // inbound worker decryption never contends with outbound UDP I/O.
                    drop(core);
                    if matches!(udp.send_to(&wire_buf[..len], addr), Ok(n) if n == len) {
                        return Ok(());
                    }
                    core = handle.lock().map_err(|_| Error::State)?;
                    core.errors = core.errors.saturating_add(1);
                    // The network can have ended or moved in the meantime.
                    if !self.owns(&core)
                        || !core.authorized()
                        || core.node.peer_path_revision(self.peer) != Some(self.path_revision)
                    {
                        return Err(Error::State);
                    }
                    // A dead direct path must not hold up what the relay can
                    // still carry.
                    last = Error::Unavailable;
                    continue;
                }
                let traffic = priority.map_or(Traffic::Protocol, Traffic::Scope);
                core.tx_buf[..len].copy_from_slice(&wire_buf[..len]);
                let result = core.send_tx_buf(addr, len, traffic);
                match result {
                    Err(e @ (Error::Capacity | Error::NoRoute | Error::Unavailable)) => last = e,
                    done => return done,
                }
                continue;
            }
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

    /// The next packet from before the path changed, which [`Self::recv_timeout`]
    /// does not give out any more. No answer to it would arrive.
    pub(crate) fn arrived_before(&self) -> Option<ChannelInbound> {
        self.refused.take().or_else(|| self.rx.try_recv().ok())
    }

    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> std::result::Result<ChannelInbound, mpsc::RecvTimeoutError> {
        let event = self.rx.recv_timeout(timeout)?;
        if self.admits(&event) {
            return Ok(event);
        }
        self.refused.set(Some(event));
        Err(mpsc::RecvTimeoutError::Disconnected)
    }

    /// Whether this handle and the path of a frame are still valid.
    fn admits(&self, event: &ChannelInbound) -> bool {
        let Some(handle) = self.core.upgrade() else {
            return false;
        };
        let Ok(core) = handle.lock() else {
            return false;
        };
        self.owns(&core)
            && core.authorized()
            && core.node.has_app_scope(self.peer, self.scope)
            && (matches!(event, ChannelInbound::PathReset { .. })
                || core.node.peer_path_revision(self.peer) == Some(self.path_revision))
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

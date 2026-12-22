use super::*;
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};

#[derive(Clone, Copy, Default)]
pub(crate) struct Settings {
    pub priority: Priority,
    pub expiry: Option<Duration>,
    pub passive: bool,
    pub probe: bool,
}

/// Reliable and ordered by default. Select a different delivery mode before opening.
pub struct ChannelBuilder {
    pub(super) peer: Peer,
    pub(super) name: String,
    pub(super) kind: ChannelKind,
    pub(super) settings: Settings,
}
impl ChannelBuilder {
    /// Sequenced updates with a 150 ms lifetime and interactive scheduling.
    pub fn realtime(self) -> Unreliable {
        self.unreliable()
            .sequenced()
            .priority(Priority::Interactive)
            .expires_after(Duration::from_millis(150))
    }
    /// Reliable delivery using background admission and a smaller queue.
    pub fn background(self) -> Self {
        self.priority(Priority::Background)
    }
    pub fn reliable(self) -> Reliable {
        Reliable(self)
    }
    pub fn unreliable(mut self) -> Unreliable {
        self.kind = ChannelKind::Datagram;
        Unreliable(self)
    }
    pub fn priority(mut self, priority: Priority) -> Self {
        self.settings.priority = priority;
        self
    }
    pub async fn open(self) -> Result<MessageChannel> {
        MessageChannel::configured(self.peer, self.kind, &self.name, None, self.settings).await
    }
    pub async fn accept(mut self) -> Result<MessageChannel> {
        self.settings.passive = true;
        self.open().await
    }
}
pub struct Reliable(ChannelBuilder);
impl Reliable {
    pub fn ordered(self) -> Ordered {
        Ordered(self.0)
    }
}
pub struct Ordered(ChannelBuilder);
impl Ordered {
    pub fn priority(self, priority: Priority) -> Self {
        Self(self.0.priority(priority))
    }
    pub async fn open(self) -> Result<MessageChannel> {
        self.0.open().await
    }
    pub async fn accept(self) -> Result<MessageChannel> {
        self.0.accept().await
    }
}
pub struct Unreliable(ChannelBuilder);
impl Unreliable {
    pub fn sequenced(mut self) -> Self {
        if self.0.kind != ChannelKind::Latest {
            self.0.kind = ChannelKind::Sequenced;
        }
        self
    }
    pub fn latest_only(mut self) -> Self {
        self.0.kind = ChannelKind::Latest;
        self
    }
    pub fn expires_after(mut self, ttl: Duration) -> Self {
        self.0.settings.expiry = Some(ttl);
        self
    }
    pub fn priority(self, priority: Priority) -> Self {
        Self(self.0.priority(priority))
    }
    pub async fn open(self) -> Result<MessageChannel> {
        self.0.open().await
    }
    pub async fn accept(self) -> Result<MessageChannel> {
        self.0.accept().await
    }
}

type Acceptance = BoxFuture<'static, (Id, Result<MessageChannel>)>;
pub struct Listener {
    network: LeyNet,
    name: String,
    overflow: bool,
    allowed: std::collections::BTreeSet<Id>,
    pending: FuturesUnordered<Acceptance>,
    retry: tokio::sync::watch::Sender<()>,
}
impl LeyNet {
    pub fn listen(&self, name: &str) -> Listener {
        Listener {
            network: self.clone(),
            name: name.into(),
            overflow: false,
            allowed: Default::default(),
            pending: Default::default(),
            retry: tokio::sync::watch::channel(()).0,
        }
    }
}
impl Listener {
    /// Only explicitly selected roster entries can open this listener.
    pub fn allow(mut self, ids: impl IntoIterator<Item = Id>) -> Self {
        let budget = self.network.resource_budget().channels;
        for (index, id) in ids.into_iter().enumerate() {
            if index >= crate::mesh::LIMIT
                || (self.allowed.len() >= budget && !self.allowed.contains(&id))
            {
                self.overflow = true;
                break;
            }
            if self.allowed.insert(id) {
                self.arm(id, async {});
            }
        }
        self
    }
    fn arm(&mut self, id: Id, ready: impl std::future::Future<Output = ()> + Send + 'static) {
        let network = self.network.clone();
        let name = self.name.clone();
        self.pending.push(Box::pin(async move {
            ready.await;
            let result = async { network.peer(id)?.channel(&name).accept().await }.await;
            (id, result)
        }));
    }
    /// Validate the channel name and allowlist against the current roster
    /// without opening routes. Actual admission rechecks the current grant.
    pub fn validate(&self) -> Result<()> {
        if self.overflow {
            return Err(Error::Capacity);
        }
        self.network
            .recipients(
                &self.name,
                self.allowed.iter().copied(),
                self.network.resource_budget().channels,
            )
            .map(drop)
    }
    /// One live channel per allowed peer. Failed opens stay armed for the next call.
    pub async fn accept(&mut self) -> Result<MessageChannel> {
        self.next_open(false).await
    }
    /// Wait through capacity pressure and platform pauses. Permanent refusals
    /// are returned to the application. Cancelling a wait preserves the listener.
    pub async fn accept_when_ready(&mut self) -> Result<MessageChannel> {
        self.next_open(true).await
    }
    async fn next_open(&mut self, wait: bool) -> Result<MessageChannel> {
        if self.overflow {
            return Err(Error::Capacity);
        }
        // A cancelled waiting call must not force a later immediate call
        // to inherit a pending policy or capacity wait.
        if !wait {
            self.retry.send_replace(());
        }
        loop {
            let mut changed = self.network.runtime.changes.subscribe();
            let mut capacity = self.network.runtime.capacity_changed.subscribe();
            let (id, result) = self.pending.next().await.ok_or(Error::Denied)?;
            match result {
                Ok(channel) => {
                    self.arm(id, channel.termination());
                    return Ok(channel);
                }
                Err(e) => {
                    if matches!(e, Error::NoRoute) && self.network.peer(id).is_err() {
                        self.allowed.remove(&id);
                        return Err(e);
                    }
                    if !wait {
                        self.arm(id, async {});
                        return Err(e);
                    }
                    let temporary = matches!(
                        e,
                        Error::Capacity | Error::Unavailable | Error::ServiceUnavailable
                    ) || (matches!(e, Error::Denied | Error::State)
                        && (self.network.runtime.suspended.load(Ordering::Acquire)
                            || !self.network.runtime.permits(id, ChannelKind::Messages)?
                            || changed.has_changed().unwrap_or(false)));
                    if !temporary {
                        self.arm(id, async {});
                        return Err(e);
                    }
                    // Delay only this peer. A paused peer must never hold up
                    // other accepts that are ready to be polled.
                    let mut retry = self.retry.subscribe();
                    let full =
                        matches!(e, Error::Capacity) && self.network.runtime.available(id)? == 0;
                    let backoff = !full && !matches!(e, Error::Denied | Error::State);
                    self.arm(id, async move {
                        tokio::select! {
                            _ = changed.changed() => {},
                            _ = retry.changed() => {},
                            _ = capacity.changed(), if full => {},
                            _ = tokio::time::sleep(Duration::from_millis(50)), if backoff => {},
                        }
                    });
                    self.network.lock().map(drop)?;
                }
            }
        }
    }
}

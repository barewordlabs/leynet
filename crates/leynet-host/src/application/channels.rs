use super::*;
use crate::channel::named::Binding;
use crate::host::{Allowed, Doorbell};
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use std::collections::BTreeSet;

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

/// How long a peer that rang may take to complete its opening.
const COMPLETION: Duration = Duration::from_secs(10);

/// Accepts one kind of channel for one name. Only peers that are opening it use
/// a channel, so it can authorize a whole network on the smallest profile.
pub(crate) struct Door {
    pub(crate) network: LeyNet,
    pub(crate) name: String,
    kind: ChannelKind,
    allowed: Allowed,
    overflow: bool,
    bell: Option<Doorbell>,
    opening: FuturesUnordered<BoxFuture<'static, (Id, Option<MessageChannel>)>>,
    busy: BTreeSet<Id>,
}
impl Door {
    pub(crate) fn new(network: &LeyNet, name: &str, kind: ChannelKind) -> Self {
        Self {
            network: network.clone(),
            name: name.into(),
            kind,
            allowed: Allowed::Only(Default::default()),
            overflow: false,
            bell: None,
            opening: Default::default(),
            busy: Default::default(),
        }
    }
    pub(crate) fn allow(&mut self, ids: impl IntoIterator<Item = Id>) {
        if let Allowed::Only(allowed) = &mut self.allowed {
            let allowed = Arc::make_mut(allowed);
            for id in ids {
                if allowed.len() >= crate::mesh::LIMIT && !allowed.contains(&id) {
                    self.overflow = true;
                    break;
                }
                allowed.insert(id);
            }
        }
        // Register again with the new list. Openers repeat their first frame.
        self.bell = None;
    }
    pub(crate) fn allow_members(&mut self) {
        (self.allowed, self.overflow, self.bell) = (Allowed::Members, false, None);
    }
    pub(crate) fn validate(&self) -> Result<()> {
        Binding::new(self.kind, &self.name, None)?;
        if self.overflow {
            return Err(Error::Capacity);
        }
        let Allowed::Only(ids) = &self.allowed else {
            return Ok(());
        };
        if ids.is_empty() {
            return Err(Error::Configuration);
        }
        if self.network.lock()?.host.known(&self.allowed)?.len() < ids.len() {
            return Err(Error::NoRoute);
        }
        Ok(())
    }
    /// Why nobody could open this name now, and whether waiting can help.
    fn refusal(&self) -> Result<Option<(Error, bool)>> {
        if self.overflow {
            return Ok(Some((Error::Capacity, false)));
        }
        if matches!(&self.allowed, Allowed::Only(ids) if ids.is_empty()) {
            return Ok(Some((Error::Denied, false)));
        }
        // The policy is the application's code. Never call it under the lock.
        let (known, passing) = {
            let state = self.network.lock()?;
            if !state.host.is_running() {
                return Ok(None);
            }
            (state.host.known(&self.allowed)?, state.roster_unknown()?)
        };
        let rt = &self.network.runtime;
        if known.is_empty() {
            let members = matches!(self.allowed, Allowed::Members);
            return Ok((!members).then_some((Error::NoRoute, passing)));
        }
        let (mut accepted, mut permitted) = (false, false);
        for id in known {
            if !rt.policy.allow_channel(id, &self.name, self.kind) {
                continue;
            }
            accepted = true;
            if !rt.permits(id, self.kind)? {
                continue;
            }
            permitted = true;
            if rt.available(id)? > 0 {
                return Ok(None);
            }
        }
        Ok(Some(match (accepted, permitted) {
            (false, _) => (Error::Denied, false),
            (_, false) => (Error::Denied, true),
            _ => (Error::Capacity, true),
        }))
    }
    /// Start a channel for each peer that rang, as far as limits allow. The
    /// others ring again while they are trying.
    fn answer(&mut self) -> Result<()> {
        if self.bell.is_none() {
            let binding = Binding::new(self.kind, &self.name, None)?;
            let state = self.network.lock()?;
            // While the host is stopped the caller waits for it to start.
            if state.host.is_running() {
                let (scope, route) = (binding.scope(), binding.route());
                let bell = state.host.listen(scope, route, self.allowed.clone())?;
                self.bell = Some(bell);
            }
        }
        let rt = self.network.runtime.clone();
        while rt.channels.available_permits() > 0 {
            let id = match self.bell.as_ref().map(Doorbell::next) {
                Some(Ok(Some(id))) => id,
                Some(Err(_)) => {
                    self.bell = None;
                    break;
                }
                _ => break,
            };
            if !rt.policy.allow_channel(id, &self.name, self.kind)
                || !rt.permits(id, self.kind)?
                || !self.busy.insert(id)
            {
                continue;
            }
            let peer = Peer {
                network: self.network.clone(),
                id,
            };
            let (name, kind) = (self.name.clone(), self.kind);
            let settings = Settings {
                passive: true,
                priority: match kind {
                    ChannelKind::Rpc => Priority::Interactive,
                    _ => Priority::default(),
                },
                ..Settings::default()
            };
            self.opening.push(Box::pin(async move {
                let open = MessageChannel::configured(peer, kind, &name, None, settings);
                let result = tokio::time::timeout(COMPLETION, open).await;
                (id, result.ok().and_then(Result::ok))
            }));
        }
        Ok(())
    }
    pub(crate) async fn next(&mut self, wait: bool) -> Result<MessageChannel> {
        loop {
            let mut changed = self.network.runtime.changes.subscribe();
            let mut capacity = self.network.runtime.capacity_changed.subscribe();
            self.answer()?;
            if self.opening.is_empty()
                && let Some((error, passing)) = self.refusal()?
                && !(wait && passing)
            {
                return Err(error);
            }
            let (bell, opening) = (&self.bell, &mut self.opening);
            let rung = async {
                match bell {
                    Some(bell) => bell.rung().await,
                    None => tokio::time::sleep(Duration::from_millis(250)).await,
                }
            };
            tokio::select! {
                Some((id, channel)) = opening.next(), if !opening.is_empty() => {
                    self.busy.remove(&id);
                    if let Some(channel) = channel {
                        return Ok(channel);
                    }
                }
                () = rung => {}
                _ = changed.changed() => {}
                _ = capacity.changed() => {}
            }
        }
    }
}

/// Accepts reliable ordered channels under one name.
///
/// It can authorize a whole network. A device only uses one of the profile's
/// channels from the moment it opens the name until that channel closes.
pub struct Listener(Door);
impl LeyNet {
    /// Accept channels from the devices that you allow. Use one listener per
    /// name, because a second one fails with [`Error::State`].
    pub fn listen(&self, name: &str) -> Listener {
        Listener(Door::new(self, name, ChannelKind::Messages))
    }
}
impl Listener {
    /// Add devices by ID.
    pub fn allow(mut self, ids: impl IntoIterator<Item = Id>) -> Self {
        self.0.allow(ids);
        self
    }
    /// Allow every device in this network that may use services, including
    /// those that join later.
    pub fn allow_members(mut self) -> Self {
        self.0.allow_members();
        self
    }
    /// Check the name and that every allowed device is in the roster, without
    /// opening anything. Opening checks the current grant again.
    pub fn validate(&self) -> Result<()> {
        self.0.validate()
    }
    /// The next channel, at most one at a time for each device. Fails at once
    /// if no allowed device could open one now. Cancel it freely.
    pub async fn accept(&mut self) -> Result<MessageChannel> {
        self.0.next(false).await
    }
    /// Like [`Self::accept`], but waits through full budgets and pauses. Lasting
    /// refusals are still returned.
    pub async fn accept_when_ready(&mut self) -> Result<MessageChannel> {
        self.0.next(true).await
    }
}

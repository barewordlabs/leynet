//! Application-owned networks using the same managed host as the low-level API.
mod broadcast;
mod channels;
mod connectivity;
mod directory;
pub use connectivity::*;
mod group;
mod health;
pub use health::*;
pub(crate) mod recovery;
pub use broadcast::*;
pub use recovery::{
    Inventory, Operation, Problem, RecoveryBook, RecoveryOutcome, RecoveryResult, RecoveryWatch,
    Retry, Unresolved, WorkDetails, WorkItem, WorkState, WriterStatus,
};
mod trust;
pub use group::*;
pub use trust::{Recovery, TrustRequest, Trustees};
mod discovery;
mod payloads;
mod resources;
#[cfg(feature = "simulation")]
pub mod simulation;
mod storage;
pub use discovery::{DiscoveryProvider, Nearby, NearbyDevice};
pub use payloads::PayloadStore;
pub use resources::{NetworkConditions, ResourceKind, ResourceUse};
pub(crate) mod runtime;
use crate::waiting::Mutex;
use crate::{
    Error, Host, HostConfig, MessageChannel, Options, Result, Snapshot,
    config::app_domain_from_namespace,
    identity::{Id, Identity},
    meeting::Server,
    mesh::{Access, Layer, Status},
    pass::MeetingPass,
    rendezvous::{SelectorPolicy, validate_endpoint},
};
pub use channels::*;
pub(crate) use runtime::Pace;
use runtime::Runtime;
pub use runtime::{
    ChannelKind, DeploymentProfile, Diagnostics, FlowLimits, FlowSample, IdentityProvider,
    NetworkEvent, Observation, Policy, Pressure, Priority, ResourceBudget, Scheduler,
};
use std::sync::atomic::Ordering;
use std::{
    net::SocketAddr,
    sync::{Arc, MutexGuard},
    time::Duration,
};
use storage::Store;
pub use storage::{FileStorage, MemoryStorage, Storage};
use zeroize::Zeroizing;

const PURPOSE: u8 = 2;

#[derive(Default)]
pub struct Builder {
    on_demand: bool,
    profile: DeploymentProfile,
    identity: Option<Identity>,
    carrier: Option<(Vec<crate::mesh::Contact>, Arc<dyn crate::DatagramCarrier>)>,
    provider: Option<Arc<dyn IdentityProvider>>,
    keys: Option<Arc<dyn crate::KeyStore>>,
    policy: Option<Arc<dyn Policy>>,
    scheduler: Option<Arc<dyn Scheduler>>,
    namespace: String,
    storage: Option<Box<dyn Storage>>,
    meeting: Option<String>,
    relay_fallback: Option<String>,
    meeting_pass: Option<MeetingPass>,
    network_io: Option<Arc<dyn crate::NetworkIo>>,
    port_mapping: Option<bool>,
    config: HostConfig,
    interests: Option<Arc<crate::mesh::Interests>>,
    transport: Option<Arc<dyn crate::DatagramCarrier>>,
    path_policy: Option<Arc<dyn crate::PathPolicy>>,
    offline_window: Option<Duration>,
    wrapped: bool,
    required: crate::KeyProtection,
}

impl Builder {
    /// Say that [`Self::identity`] is kept encrypted by a platform key and was
    /// only decrypted for this network.
    pub fn wrapped_identity(mut self, identity: Identity) -> Self {
        self.wrapped = true;
        self.identity(identity)
    }
    /// Refuse to build with a weaker key than this.
    pub fn require_key_protection(mut self, minimum: crate::KeyProtection) -> Self {
        self.required = minimum;
        self
    }
    /// Defer handshakes with directory peers until requested locally or remotely.
    pub fn on_demand(mut self) -> Self {
        self.on_demand = true;
        self
    }
    /// Initialize the owner's persistent symmetric directory projection.
    pub fn interests(mut self, graph: crate::mesh::Interests) -> Self {
        self.interests = Some(Arc::new(graph));
        self
    }
    pub fn profile(mut self, profile: DeploymentProfile) -> Self {
        self.profile = profile;
        self
    }
    pub fn identity(mut self, identity: Identity) -> Self {
        self.identity = Some(identity);
        self
    }
    /// Use non-exportable root and profile X25519 slots for Noise and meeting rooms.
    pub fn key_store(mut self, store: impl crate::KeyStore + 'static) -> Self {
        self.keys = Some(Arc::new(store));
        self
    }
    pub fn identity_provider(mut self, provider: impl IdentityProvider + 'static) -> Self {
        self.provider = Some(Arc::new(provider));
        self
    }
    pub fn policy(mut self, policy: impl Policy + 'static) -> Self {
        self.policy = Some(Arc::new(policy));
        self
    }
    pub fn scheduler(mut self, scheduler: impl Scheduler + 'static) -> Self {
        self.scheduler = Some(Arc::new(scheduler));
        self
    }
    /// Add an authenticated alternative to managed channel traffic.
    pub fn transport(mut self, port: Arc<dyn crate::DatagramCarrier>) -> Self {
        self.transport = Some(port);
        self
    }
    /// Index 0 is the managed relay, 1 the application carrier, 2 direct UDP.
    pub fn path_policy(mut self, policy: impl crate::PathPolicy + 'static) -> Self {
        self.path_policy = Some(Arc::new(policy));
        self
    }
    /// Use an externally driven transport and a caller-owned, pre-authorized
    /// direct roster. Mutually exclusive with managed enrollment and storage.
    pub fn carrier(
        mut self,
        contacts: Vec<crate::mesh::Contact>,
        port: Arc<dyn crate::DatagramCarrier>,
    ) -> Self {
        self.carrier = Some((contacts, port));
        self
    }
    pub fn network_io(mut self, io: Arc<dyn crate::NetworkIo>) -> Self {
        self.network_io = Some(io);
        self
    }
    /// Enable optional LAN gateway port mapping (PCP / NAT-PMP / UPnP-IGD).
    pub fn port_mapping(mut self, enabled: bool) -> Self {
        self.port_mapping = Some(enabled);
        self
    }
    pub fn namespace(mut self, name: impl Into<String>) -> Self {
        self.namespace = name.into();
        self
    }
    pub fn storage(mut self, storage: impl Storage) -> Self {
        self.storage = Some(Box::new(storage));
        self
    }
    /// Use a second data relay if members cannot meet on the primary.
    /// Supply the same fallback on each open, including after a restart.
    pub fn relay_fallback(mut self, endpoint: impl Into<String>) -> Self {
        self.relay_fallback = Some(endpoint.into());
        self
    }
    /// Show this pass to the meeting point and its backup. See
    /// [`HostConfig::meeting_pass`](crate::HostConfig::meeting_pass).
    pub fn meeting_pass(mut self, pass: MeetingPass) -> Self {
        self.meeting_pass = Some(pass);
        self
    }
    /// Pin an external meeting point for both invitations and joins.
    pub fn meeting(mut self, meeting: impl Into<String>) -> Self {
        self.meeting = Some(meeting.into());
        self
    }
    /// Configure transport policy and platform adapters.
    pub fn config(mut self, config: HostConfig) -> Self {
        self.config = config;
        self
    }
    /// How long members keep working after losing this owner. Defaults to
    /// [`DEFAULT_OFFLINE_WINDOW`](crate::DEFAULT_OFFLINE_WINDOW). A removed
    /// member that cannot reach the owner keeps access to other members that
    /// cannot reach it either, for up to this long. Zero ends the network with
    /// its owner.
    pub fn offline_window(mut self, window: Duration) -> Self {
        self.offline_window = Some(window);
        self
    }
    pub async fn build(self) -> Result<LeyNet> {
        let network = blocking(move || self.restore()).await?;
        network.keep_directory();
        Ok(network)
    }
    fn restore(mut self) -> Result<LeyNet> {
        if self.namespace.is_empty()
            || self.namespace.len() > 160
            || self.namespace.bytes().any(|c| !c.is_ascii_graphic())
        {
            return Err(Error::Configuration);
        }
        if let Some(fallback) = self.relay_fallback {
            self.config.relay_fallback = Some(fallback);
        }
        if let Some(pass) = self.meeting_pass {
            self.config.meeting_pass = Some(pass);
        }
        if let Some(io) = self.network_io {
            self.config.network = Some(io);
        }
        if let Some(enabled) = self.port_mapping {
            self.config.port_mapping = enabled;
        }
        if let Some(m) = &self.meeting {
            self.config.validate_meeting(m)?;
        }
        use crate::profiles::Root;
        let keys = Arc::new(match (self.identity, self.provider, self.keys) {
            (Some(key), None, None) => Root::Software(key.storage_key()),
            (None, Some(provider), None) => {
                Root::Software(provider.load(&self.namespace)?.storage_key())
            }
            (None, None, Some(store)) => Root::external(store),
            _ => return Err(Error::Configuration),
        });
        let protection = match &*keys {
            Root::External(store, _) => store.protection().max(crate::KeyProtection::Delegated),
            Root::Software(_) if self.wrapped => crate::KeyProtection::Wrapped,
            Root::Software(_) => crate::KeyProtection::Software,
        };
        if protection < self.required {
            return Err(Error::Denied);
        }
        self.config.app_domain = app_domain_from_namespace(&self.namespace);
        self.config.offline_window = match self.offline_window {
            Some(window) => window,
            None if self.config.offline_window.is_zero() => crate::DEFAULT_OFFLINE_WINDOW,
            None => self.config.offline_window,
        };
        if let Some(port) = self.transport {
            self.config.transport = Some(port);
        }
        if let Some(policy) = self.path_policy {
            self.config.path_policy = policy;
        }
        if self.config.transport.is_some()
            && (self.carrier.is_some() || self.config.policy != crate::HostPolicy::Standard)
        {
            return Err(Error::Configuration);
        }
        if let Some(graph) = self.interests {
            if self
                .config
                .interests
                .as_ref()
                .is_some_and(|other| other != &graph)
            {
                return Err(Error::Configuration);
            }
            self.config.interests = Some(graph);
        }
        let initialize_interests = self.config.interests.is_some();
        let mut store = Store {
            interests: self.config.interests.clone(),
            poisoned: false,
            references: None,
            logical_bytes: 0,
            jobs: Default::default(),
            lifecycle: Default::default(),
            devices: Default::default(),
            revoked: Default::default(),
            pending: vec![],
            namespace: self.namespace,
            root: keys.resolve(None)?.contact(),
            slots: matches!(*keys, Root::External(..)).then(|| keys.clone()),
            local: false,
            storage: Some(match (self.storage, self.carrier.is_some()) {
                (Some(storage), false) => storage,
                (None, true) => Box::<MemoryStorage>::default(),
                _ => return Err(Error::Configuration),
            }),
        };
        let (profiles, carrier) = if let Some((contacts, port)) = self.carrier {
            if self.meeting.is_some()
                || self.config.network.is_some()
                || self.config.stun.is_some()
                || self.config.local_discovery
                || contacts.is_empty()
                || contacts.len() > crate::mesh::LIMIT
                || contacts.iter().any(|c| {
                    c.endpoint.is_none() || c.meet.is_some() || c.via.is_some() || c.automatic
                })
            {
                return Err(Error::Configuration);
            }
            for contact in &contacts {
                let public = crate::identity::parse_contact_card(&contact.card)?;
                if self
                    .policy
                    .as_ref()
                    .is_some_and(|p| !p.approve(&public, contact.access))
                {
                    return Err(Error::Denied);
                }
            }
            (crate::Profiles::personal(contacts), Some(port))
        } else {
            (store.restore()?, None)
        };
        if store.interests.is_some() {
            if carrier.is_some() || profiles.group().is_some_and(|g| !g.owner) {
                return Err(Error::Denied);
            }
            self.config.interests = store.interests.clone();
            if profiles.group().is_some() && initialize_interests {
                store.save(&profiles)?;
            }
        }
        let mut station = None;
        if let Some(group) = profiles.group() {
            if self.meeting.as_ref().is_some_and(|m| m != &group.meeting) {
                return Err(Error::Configuration);
            }
            if store.local {
                let addr: SocketAddr = group.meeting.parse().map_err(|_| Error::Configuration)?;
                if !addr.ip().is_loopback() || self.config.network.is_some() {
                    return Err(Error::Denied);
                }
                station = Some(Server::bind(addr)?);
            }
        }
        let mut host = Host::restore_with(keys, profiles, self.config)?;
        host.set_on_demand(self.on_demand)?;
        let mut state = State {
            directory_copy: Default::default(),
            protection,
            host,
            carrier,
            store,
            meeting: self.meeting,
            station,
            closed: false,
            resigned: false,
            meeting_somebody: Default::default(),
            invite_generation: 0,
            conditions: Default::default(),
            preferences: Default::default(),
            manual_rate: 0,
            busy: Default::default(),
            broadcasts: Default::default(),
        };
        if let Some(port) = &state.carrier {
            state.host.start_carrier(port.clone())?;
        } else if state.host.profiles().group().is_some() {
            state.resume_directory()?;
            state.host.start(Options::default())?;
        }
        Ok(LeyNet {
            runtime: Runtime::new(self.policy, self.scheduler, self.profile),
            handles: Arc::new(()),
            inner: Arc::new(Mutex::new(state)),
        })
    }
}

/// Transfer only via a trusted out-of-band channel. Deliberately has no Debug or Display.
pub struct PairCode(Zeroizing<String>);
impl PairCode {
    pub fn parse(value: String) -> Result<Self> {
        let code = Self(Zeroizing::new(value));
        code.parts()?;
        Ok(code)
    }
    pub fn deep_link(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("leynet://pair/{}", hex::encode(self.expose())))
    }
    pub fn from_link(value: &str) -> Result<Self> {
        if value.len() > 4096 {
            return Err(Error::WrongCode);
        }
        let bytes = hex::decode(
            value
                .strip_prefix("leynet://pair/")
                .ok_or(Error::WrongCode)?,
        )
        .map_err(|_| Error::WrongCode)?;
        Self::parse(String::from_utf8(bytes).map_err(|_| Error::WrongCode)?)
    }
    /// The SVG contains the one-time code. Treat it like an invitation.
    pub fn qr_svg(&self) -> Result<Zeroizing<String>> {
        let code = qrcode::QrCode::new(self.deep_link().as_bytes()).map_err(|_| Error::Capacity)?;
        Ok(Zeroizing::new(
            code.render::<qrcode::render::svg::Color>().build(),
        ))
    }
    /// Compact Unicode QR code for a terminal. Contains the one-time code.
    pub fn qr_unicode(&self) -> Result<Zeroizing<String>> {
        let code = qrcode::QrCode::new(self.deep_link().as_bytes()).map_err(|_| Error::Capacity)?;
        Ok(Zeroizing::new(
            code.render::<qrcode::render::unicode::Dense1x2>()
                .quiet_zone(true)
                .build(),
        ))
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    fn parts(&self) -> Result<(&str, &str)> {
        let (endpoint, digits) = self
            .0
            .strip_prefix("lyn1/")
            .and_then(|v| v.split_once('/'))
            .ok_or(Error::WrongCode)?;
        validate_endpoint(endpoint)?;
        if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::WrongCode);
        }
        Ok((endpoint, digits))
    }
}
/// Authenticated public identity presented for a local decision.
pub struct Enrollment {
    pub peer: Id,
    pub public_key: [u8; 32],
    pub access: Access,
}
/// Single-use approval, bound to the active invitation and network epoch.
/// Dropping it declines the invitation.
pub struct PendingApproval {
    network: LeyNet,
    epoch: u64,
    token: u64,
    pair: crate::Pairing,
    access: Access,
    expires: tokio::time::Instant,
}
impl PendingApproval {
    pub fn enrollment(&self) -> Enrollment {
        Enrollment {
            peer: Id::of_public_key(&self.pair.peer),
            public_key: self.pair.peer,
            access: self.access,
        }
    }
    /// How much time is left to decide. The other device does not wait longer.
    pub fn remaining(&self) -> Duration {
        let now = tokio::time::Instant::now();
        self.expires.saturating_duration_since(now)
    }
    pub async fn approve(self) -> Result<Peer> {
        self.commit(None, vec![], false).await
    }
    /// Owner-authorized replacement. Verify the enrollment with the device
    /// owner first. The old grant and the invitation must have equal access.
    pub async fn replace(self, old: Id) -> Result<Peer> {
        self.commit(Some(old), vec![], false).await
    }
    async fn commit(self, replace: Option<Id>, voters: Vec<Id>, delegated: bool) -> Result<Peer> {
        let id = self.enrollment().peer;
        let rt = self.network.runtime.clone();
        self.network
            .change_membership(replace, move |s| {
                if tokio::time::Instant::now() >= self.expires {
                    return Err(Error::CodeExpired);
                }
                if self.epoch != rt.generation() || self.token != s.invite_generation {
                    return Err(Error::Cancelled);
                }
                trust::validate(s, &voters, delegated, replace)?;
                if s.store.revoked.contains(&id)
                    || replace.is_some_and(|old| {
                        s.store.pending.contains(&old)
                            || !rt
                                .policy
                                .approve_replacement(old, &self.pair.peer, self.access)
                    })
                {
                    return Err(Error::Denied);
                }
                let previous = replace.map(|id| s.card(id)).transpose()?;
                if replace.is_some() {
                    s.store.check_block()?;
                }
                let approved = s
                    .host
                    .commit_approval(self.pair, self.access, replace, |p| match replace {
                        Some(old) => {
                            s.store
                                .retire(p, old, previous.ok_or(Error::State)?, Some(id), true)
                        }
                        None => s.store.stage(p, id),
                    });
                if replace.is_some() {
                    s.refresh_interests()?;
                }
                approved
            })
            .await?;
        if let Some(old) = replace {
            self.network
                .runtime
                .signal(NetworkEvent::Forgotten { peer: old.text() });
            self.network.runtime.record(
                "device_replaced",
                "The previous identity is revoked. Reconcile the new enrollment.",
            );
        }
        self.network.reconcile(id, Duration::from_secs(15)).await
    }
}
struct State {
    directory_copy: health::DirectoryCopy,
    protection: crate::KeyProtection,
    conditions: NetworkConditions,
    preferences: crate::PathPreferences,
    manual_rate: u32,
    carrier: Option<Arc<dyn crate::DatagramCarrier>>,
    host: Host,
    store: Store,
    meeting: Option<String>,
    station: Option<Server>,
    closed: bool,
    /// The store may already say that another device owns this network. This one
    /// must not come back as a second owner.
    resigned: bool,
    /// Shared with an `invite()` or a `pair()` that talks to the meeting point.
    meeting_somebody: Arc<()>,
    invite_generation: u64,
    // Per-open-job withdrawals survive an immediate re-enrollment.
    busy: std::collections::BTreeMap<String, std::collections::BTreeSet<Id>>,
    broadcasts: std::collections::BTreeMap<String, std::sync::Weak<Mutex<broadcast::Log>>>,
}

impl State {
    fn check_owner(&self) -> Result<()> {
        if self.resigned {
            return Err(Error::DeliveryUncertain);
        }
        Ok(())
    }
    /// Fails while an `invite()` or `pair()` runs. Holds others back while the
    /// result lives.
    fn begin_meeting(&self) -> Result<Arc<()>> {
        if Arc::strong_count(&self.meeting_somebody) > 1 {
            return Err(Error::State);
        }
        Ok(self.meeting_somebody.clone())
    }
    fn card(&self, id: Id) -> Result<String> {
        self.host
            .profiles()
            .peers()
            .iter()
            .find(|c| crate::mesh::contact_id(c) == Some(id))
            .map(|c| c.card.clone())
            .ok_or(Error::NoRoute)
    }
    fn refresh_interests(&mut self) -> Result<()> {
        if let Some(graph) = self.store.interests.clone()
            && let Err(e) = self.host.set_interests(graph)
        {
            self.host.stop();
            return Err(e);
        }
        Ok(())
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::State)?
}

/// One shared host. Peer and channel handles keep it alive until explicitly shut down.
#[derive(Clone)]
pub struct LeyNet {
    pub(crate) runtime: Arc<Runtime>,
    // Counts application handles. Background work holds only the state.
    handles: Arc<()>,
    inner: Arc<Mutex<State>>,
}

impl LeyNet {
    /// Adopt a live, fenced resident host for application services. Roster
    /// writes require the daemon's separate administration mode.
    #[cfg(feature = "resident")]
    pub fn resident(host: Host, namespace: String) -> Result<Self> {
        if !host.profiles().dedicated()
            || !host.is_running()
            || namespace.is_empty()
            || namespace.len() > 160
            || !namespace.bytes().all(|b| b.is_ascii_graphic())
            || host.config().app_domain != app_domain_from_namespace(&namespace)
        {
            return Err(Error::Configuration);
        }
        let store = Store {
            interests: None,
            poisoned: false,
            references: None,
            logical_bytes: 0,
            jobs: Default::default(),
            lifecycle: Default::default(),
            devices: Default::default(),
            revoked: Default::default(),
            pending: vec![],
            namespace,
            local: false,
            root: host.key_handle()?.contact(),
            slots: None,
            storage: None,
        };
        Ok(Self {
            runtime: Runtime::new(None, None, DeploymentProfile::Server),
            handles: Arc::new(()),
            inner: Arc::new(Mutex::new(State {
                directory_copy: Default::default(),
                protection: Default::default(),
                host,
                carrier: None,
                store,
                meeting: None,
                station: None,
                closed: false,
                resigned: false,
                meeting_somebody: Default::default(),
                invite_generation: 0,
                conditions: Default::default(),
                preferences: Default::default(),
                manual_rate: 0,
                busy: Default::default(),
                broadcasts: Default::default(),
            })),
        })
    }
    pub fn builder() -> Builder {
        Builder::default()
    }
    pub(crate) fn last_handle(&self) -> bool {
        Arc::strong_count(&self.handles) == 1
    }
    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        let state = self.inner.lock().map_err(|_| Error::State)?;
        if state.closed {
            return Err(Error::State);
        }
        Ok(state)
    }
    async fn update<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let network = self.clone();
        blocking(move || {
            let mut state = network.lock()?;
            f(&mut state)
        })
        .await
    }
    /// A bounded timeline with no peer identifiers, addresses, labels or payloads.
    pub fn diagnostics(&self) -> Result<Diagnostics> {
        self.runtime.diagnostics()
    }
    /// Persist a symmetric projection and refresh the running owner.
    pub async fn set_interests(&self, graph: crate::mesh::Interests) -> Result<()> {
        self.update(move |s| {
            let graph = Arc::new(graph);
            let old = s.store.interests.replace(graph.clone());
            if let Err(e) = s.store.save(s.host.profiles()) {
                s.store.interests = old;
                return Err(e);
            }
            if let Err(e) = s.host.set_interests(graph) {
                s.host.stop();
                return Err(e);
            }
            Ok(())
        })
        .await
    }
    /// Controls future directory admissions. Existing sessions stay open.
    pub fn set_on_demand(&self, enabled: bool) -> Result<()> {
        self.lock()?.host.set_on_demand(enabled)
    }
    pub fn resource_budget(&self) -> ResourceBudget {
        self.runtime.budget
    }
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<NetworkEvent> {
        self.runtime.events.subscribe()
    }
    /// Release sockets and invalidate outstanding sends. Unclaimed invitations are cancelled.
    pub async fn suspend(&self) -> Result<()> {
        let rt = self.runtime.clone();
        self.update(move |s| {
            if !rt.suspended.swap(true, Ordering::AcqRel) {
                rt.epoch.fetch_add(1, Ordering::Release);
                s.host.stop();
                rt.signal(NetworkEvent::Suspended);
            }
            Ok(())
        })
        .await
    }
    pub async fn resume(&self) -> Result<()> {
        self.restart(None, false).await
    }
    pub async fn rebind(&self) -> Result<()> {
        self.restart(None, true).await
    }
    /// Replace a platform network generation without falling back to the default network.
    pub async fn migrate(&self, io: Arc<dyn crate::NetworkIo>) -> Result<()> {
        self.restart(Some(io), true).await
    }
    async fn restart(&self, io: Option<Arc<dyn crate::NetworkIo>>, force: bool) -> Result<()> {
        let rt = self.runtime.clone();
        self.update(move |s| {
            if !force && !rt.suspended.load(Ordering::Acquire) {
                return Ok(());
            }
            if io.is_some() && (s.station.is_some() || s.carrier.is_some()) {
                return Err(Error::Denied);
            }
            s.check_owner()?;
            rt.suspended.store(true, Ordering::Release);
            rt.epoch.fetch_add(1, Ordering::Release);
            s.host.stop();
            if let Some(io) = io {
                s.host.replace_network(io);
            }
            if let Some(port) = &s.carrier {
                s.host.start_carrier(port.clone())?;
            } else if s.host.profiles().group().is_some() {
                s.host.start(Options::default())?;
            }
            rt.suspended.store(false, Ordering::Release);
            rt.signal(NetworkEvent::Resumed);
            Ok(())
        })
        .await
    }
    pub async fn invite(&self) -> Result<PairCode> {
        self.invite_with_access(Access::Services).await
    }
    pub async fn invite_with_access(&self, access: Access) -> Result<PairCode> {
        let network = self.clone();
        // The meeting point can take seconds to answer, so ask it without the lock.
        // Everything else goes on meanwhile, also on the thread that may serve it.
        blocking(move || {
            let suspended = &network.runtime.suspended;
            let policy = SelectorPolicy::unrestricted();
            let (offer, endpoint, generation, _only) = {
                let mut state = network.lock()?;
                let s = &mut *state;
                if s.carrier.is_some() {
                    return Err(Error::Denied);
                }
                s.check_owner()?;
                if suspended.load(Ordering::Acquire) {
                    return Err(Error::State);
                }
                let only = s.begin_meeting()?;
                let (offer, endpoint) = if let Some(group) = s.host.profiles().group() {
                    let endpoint = group.meeting.clone();
                    (s.host.prepare_invite(access, PURPOSE, policy)?, endpoint)
                } else {
                    let endpoint = if let Some(m) = &s.meeting {
                        m.clone()
                    } else {
                        if s.host.config().network.is_some() {
                            return Err(Error::Denied);
                        }
                        let server = Server::bind(([127, 0, 0, 1], 0).into())?;
                        let endpoint = server.address().to_string();
                        s.station = Some(server);
                        s.store.local = true;
                        endpoint
                    };
                    let name = "Workspace".into();
                    let meeting = endpoint.clone();
                    let offer = s
                        .host
                        .prepare_network(name, meeting, access, PURPOSE, policy)?;
                    (offer, endpoint)
                };
                (offer, endpoint, s.invite_generation, only)
            };
            let (offered, digits) = offer.reserve()?;
            let digits = Zeroizing::new(digits);
            let mut state = network.lock()?;
            let s = &mut *state;
            if s.invite_generation != generation {
                return Err(Error::Cancelled);
            }
            s.check_owner()?;
            if suspended.load(Ordering::Acquire) {
                return Err(Error::State);
            }
            s.host.install_invite(offered, |p| s.store.save(p))?;
            s.invite_generation = s.invite_generation.wrapping_add(1);
            if !s.host.is_running() {
                s.host.start(Options::default())?;
            }
            PairCode::parse(format!("lyn1/{endpoint}/{}", digits.as_str()))
        })
        .await
    }
    pub async fn cancel_invite(&self) -> Result<()> {
        self.update(|s| {
            s.invite_generation = s.invite_generation.wrapping_add(1);
            s.host.cancel_invite();
            Ok(())
        })
        .await
    }
    /// Drive the owner's half of a one-use enrollment. Call concurrently with pair.
    pub async fn accept(&self) -> Result<Peer> {
        self.accept_with(|_| async { true }).await
    }
    /// The decision runs outside the host lock. Cancellation or a superseding
    /// invitation invalidates the decision. There are 20s for it.
    pub async fn accept_with<F, Fut>(&self, approve: F) -> Result<Peer>
    where
        F: FnOnce(Enrollment) -> Fut,
        Fut: Future<Output = bool>,
    {
        let pending = self.review().await?;
        if !tokio::time::timeout_at(pending.expires, approve(pending.enrollment()))
            .await
            .map_err(|_| Error::CodeExpired)?
        {
            return Err(Error::Denied);
        }
        pending.approve().await
    }
    /// Wait for the device that uses the current invitation. Fails with
    /// [`Error::Cancelled`] once that one is withdrawn, also if another follows.
    pub async fn review(&self) -> Result<PendingApproval> {
        let rt = self.runtime.clone();
        let epoch = rt.generation();
        let token = self.lock()?.invite_generation;
        let (pair, access) = loop {
            let poll = move |s: &mut State| {
                if s.invite_generation != token {
                    return Err(Error::Cancelled);
                }
                s.host.poll_approval()
            };
            if let Some(pending) = self.update(poll).await? {
                break pending;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        if self
            .lock()?
            .store
            .revoked
            .contains(&Id::of_public_key(&pair.peer))
            || !rt.policy.approve(&pair.peer, access)
        {
            return Err(Error::Denied);
        }
        Ok(PendingApproval {
            pair,
            token,
            epoch,
            network: self.clone(),
            access,
            expires: tokio::time::Instant::now() + crate::invite::APPROVAL,
        })
    }
    /// Saved peers whose authenticated connection has not yet been observed.
    pub fn pending_enrollments(&self) -> Result<Vec<Id>> {
        Ok(self.lock()?.store.pending.clone())
    }
    pub async fn reconcile(&self, id: Id, timeout: Duration) -> Result<Peer> {
        let peer = self.peer(id)?;
        if !self.pending_enrollments()?.contains(&id) {
            return Ok(peer);
        }
        let end = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or(Error::Configuration)?;
        loop {
            let status = peer.status()?;
            if status.online && status.negotiated.is_some() {
                self.update(move |s| {
                    if !s.host.peer_status(id)?.online {
                        return Err(Error::DeliveryUncertain);
                    }
                    s.store.confirm(s.host.profiles(), id)
                })
                .await?;
                self.runtime
                    .signal(NetworkEvent::Paired { peer: id.text() });
                return Ok(peer);
            }
            if tokio::time::Instant::now() >= end {
                self.runtime
                    .signal(NetworkEvent::EnrollmentPending { peer: id.text() });
                return Err(Error::DeliveryUncertain);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    pub async fn pair(&self, code: PairCode) -> Result<Peer> {
        self.pair_pinned(code, None).await
    }
    async fn pair_pinned(&self, code: PairCode, expected: Option<String>) -> Result<Peer> {
        let network = self.clone();
        // Somebody may have to approve this device first, which takes as long as it
        // takes. So wait for that without the lock.
        let id = blocking(move || {
            let rt = &network.runtime;
            let (joining, _only) = {
                let mut s = network.lock()?;
                if s.carrier.is_some() {
                    return Err(Error::Denied);
                }
                if rt.suspended.load(Ordering::Acquire) {
                    return Err(Error::State);
                }
                let (endpoint, digits) = code.parts()?;
                if s.meeting.as_ref().is_some_and(|m| m != endpoint) {
                    return Err(Error::Denied);
                }
                if s.host.profiles().group().is_some() {
                    return Err(Error::State);
                }
                let only = s.begin_meeting()?;
                let (endpoint, digits) = (endpoint.into(), digits.into());
                let joining = s
                    .host
                    .prepare_join(endpoint, digits, PURPOSE, "Workspace")?;
                (joining, only)
            };
            let joined = joining.claim()?;
            let owner = joined.owner().ok_or(Error::State)?;
            let id = crate::mesh::contact_id(owner).ok_or(Error::State)?;
            let key = crate::identity::parse_contact_card(&owner.card)?;
            if expected.is_some_and(|key| key != owner.card)
                || !rt.policy.approve(&key, owner.access)
            {
                return Err(Error::Denied);
            }
            let mut state = network.lock()?;
            let s = &mut *state;
            s.store.local = false;
            s.host.install_join(joined, |p| s.store.stage(p, id))?;
            // The owner has this device as a member now. If the application paused
            // its network meanwhile, it starts with `resume()`.
            if !rt.suspended.load(Ordering::Acquire) {
                s.host.start(Options::default())?;
            }
            Ok(id)
        })
        .await?;
        self.reconcile(id, Duration::from_secs(15)).await
    }
    pub fn peer(&self, id: Id) -> Result<Peer> {
        let p = Peer {
            network: self.clone(),
            id,
        };
        p.status()?;
        Ok(p)
    }
    /// The device that owns this network. None when this device owns it, or
    /// before joining one.
    pub fn owner(&self) -> Result<Option<Peer>> {
        let id = {
            let state = self.lock()?;
            let profiles = state.host.profiles();
            match profiles.group() {
                Some(group) if !group.owner => {
                    profiles.peers().first().and_then(crate::mesh::contact_id)
                }
                _ => None,
            }
        };
        id.map(|id| self.peer(id)).transpose()
    }
    /// Attach, replace or detach a managed channel carrier without interrupting pairing.
    pub fn set_transport(&self, port: Option<Arc<dyn crate::DatagramCarrier>>) -> Result<()> {
        let mut s = self.lock()?;
        if s.carrier.is_some() || s.host.config().policy != crate::HostPolicy::Standard {
            return Err(Error::Denied);
        }
        s.host.set_transport(port)
    }
    /// Replace live route preferences and discard pre-change path evidence.
    /// Reapply on an interface change even if the preferences are identical.
    pub fn set_path_preferences(&self, preferences: crate::PathPreferences) -> Result<()> {
        let mut s = self.lock()?;
        if s.carrier.is_some() || s.host.config().policy != crate::HostPolicy::Standard {
            return Err(Error::Denied);
        }
        preferences.validate()?;
        let effective = s.conditions.paths(preferences);
        s.host.set_path_preferences(effective)?;
        s.preferences = preferences;
        drop(s);
        self.runtime.record(
            "paths_changed",
            "Revalidating active routes with the new path policy.",
        );
        Ok(())
    }
    /// Cap pacing for each peer. Zero restores the deployment and scheduler limit.
    pub fn set_rate_limit(&self, bytes_per_second: u32) -> Result<()> {
        let mut s = self.lock()?;
        self.runtime
            .apply_conditions(s.conditions, bytes_per_second, false)?;
        s.manual_rate = bytes_per_second;
        Ok(())
    }
    /// Replace a pinned direct transport without falling back to OS sockets.
    pub async fn replace_carrier(&self, carrier: Arc<dyn crate::DatagramCarrier>) -> Result<()> {
        let rt = self.runtime.clone();
        self.update(move |s| {
            if s.carrier.is_none() {
                return Err(Error::Denied);
            }
            if s.host.is_running() {
                s.host.switch_carrier(carrier.clone())?;
            } else if !rt.suspended.load(Ordering::Acquire) {
                return Err(Error::State);
            }
            Ok(s.carrier.replace(carrier))
        })
        .await?;
        self.runtime.record(
            "carrier_changed",
            "Use the same logical addresses on the replacement link.",
        );
        Ok(())
    }
    /// Feed one encrypted datagram from an external carrier. Pass None
    /// at least every 200 ms to drive mesh timers, including while idle.
    pub fn drive(&self, incoming: Option<(SocketAddr, Vec<u8>)>) -> Result<()> {
        let state = self.lock()?;
        if state.carrier.is_none() {
            return Err(Error::Denied);
        }
        state.host.step(incoming)
    }
    pub fn snapshot(&self) -> Result<Snapshot> {
        self.lock()?.host.snapshot()
    }
    pub fn inject(&self, layer: Layer, packet: &[u8]) -> Result<()> {
        self.lock()?.host.inject(layer, packet)
    }
    pub fn read(&self) -> Result<Option<(Layer, Vec<u8>)>> {
        self.lock()?.host.read()
    }
    /// Update a managed member and commit the roster through the same store as pairing.
    pub async fn set_member(&self, id: Id, name: impl Into<String>, access: Access) -> Result<()> {
        let name = name.into();
        self.change_membership((!access.service()).then_some(id), move |s| {
            s.host
                .set_member(id, name, access, |p| {
                    if access.service() {
                        s.store.save(p)
                    } else {
                        s.store.withdraw_services(p, id)
                    }
                })
                .map(|_| ())
        })
        .await?;
        self.runtime
            .signal(NetworkEvent::MemberUpdated { peer: id.text() });
        Ok(())
    }
    pub fn revoked(&self) -> Result<Vec<Id>> {
        Ok(self.lock()?.store.revoked.iter().copied().collect())
    }
    /// Remove the block. A new invitation is still required.
    pub async fn allow_reenrollment(&self, id: Id) -> Result<()> {
        self.update(move |s| s.store.allow(s.host.profiles(), id))
            .await
    }
    /// Remove the grant and reject future invitations for this identity.
    pub async fn revoke(&self, id: Id) -> Result<()> {
        self.remove(id, true).await
    }
    pub async fn forget(&self, id: Id) -> Result<()> {
        self.remove(id, false).await
    }
    // Both steps run in one blocking task even if the caller cancels.
    // Release the profile before locking a topic. Requests take those locks
    // in the opposite order when they recheck permission at execution time.
    async fn change_membership<T: Send + 'static>(
        &self,
        removed: Option<Id>,
        update: impl FnOnce(&mut State) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let network = self.clone();
        blocking(move || {
            let mut state = network.lock()?;
            // Nothing can be saved in a resident network, and a failed save stops it.
            if state.store.storage.is_none() {
                return Err(Error::Denied);
            }
            let result = update(&mut state);
            let Some(id) = removed else { return result };
            if state
                .host
                .profiles()
                .peers()
                .iter()
                .any(|c| crate::mesh::contact_id(c) == Some(id) && c.access.service())
            {
                return result;
            }
            // Admission overrides belong to a service grant, not the next
            // enrollment that happens to use the same identity.
            network.runtime.restrict(id, PeerLimits::default())?;
            for revoked in state.busy.values_mut() {
                if revoked.len() < storage::MAX_REVOKED {
                    revoked.insert(id);
                }
            }
            let logs = state
                .broadcasts
                .values()
                .filter_map(std::sync::Weak::upgrade)
                .collect::<Vec<_>>();
            drop(state);
            let mut failure = None;
            for log in logs {
                if let Err(e) = log.lock().map_err(|_| Error::State)?.evict(id) {
                    failure = Some(e);
                }
            }
            if let Some(e) = failure {
                network.runtime.record(
                    "reader_withdrawal",
                    "The member has lost access. Reopen the topic store to complete withdrawal.",
                );
                return Err(e);
            }
            result
        })
        .await
    }
    async fn remove(&self, id: Id, retire: bool) -> Result<()> {
        self.change_membership(Some(id), move |s| {
            if s.carrier.is_some() {
                return Err(Error::Denied);
            }
            let card = s.card(id)?;
            if retire {
                s.store.check_block()?;
            }
            s.host
                .forget_peer(id, |p| s.store.retire(p, id, card, None, retire))?;
            s.refresh_interests()
        })
        .await?;
        self.runtime
            .signal(NetworkEvent::Forgotten { peer: id.text() });
        Ok(())
    }
    /// Give queued relay records up to two seconds to reach the local socket.
    /// Await outstanding application operations first. A flush cannot prove delivery.
    pub async fn shutdown(&self) -> Result<()> {
        let drain = self.lock()?.host.drain();
        if let Some(drain) = drain {
            let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
        }
        let last = {
            let state = self.lock()?;
            state.host.farewell();
            state.host.drain()
        };
        if let Some(last) = last {
            let _ = tokio::time::timeout(Duration::from_millis(500), last).await;
        }
        let rt = self.runtime.clone();
        let (station, storage, unmapped) = self
            .update(move |s| {
                rt.epoch.fetch_add(1, Ordering::Release);
                rt.suspended.store(false, Ordering::Release);
                rt.signal(NetworkEvent::Shutdown);
                s.closed = true;
                let _ = s.save_directory(true);
                let unmapped = s.host.unmap();
                s.host.stop();
                Ok((s.station.take(), s.store.storage.take(), unmapped))
            })
            .await?;
        // The process may exit next, and the port must not stay open.
        if let Some(task) = unmapped {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        Self::finish_shutdown(station, storage).await
    }

    // Keep the profile exclusive until the embedded listener has actually
    // returned its port. Neither wait holds the application state lock.
    async fn finish_shutdown(
        station: Option<Server>,
        storage: Option<Box<dyn Storage>>,
    ) -> Result<()> {
        let stopped = match station {
            Some(server) => server.shutdown().await,
            None => Ok(()),
        };
        blocking(move || {
            drop(storage);
            stopped
        })
        .await
    }
    pub(crate) fn channel(
        &self,
        peer: Id,
        scope: crate::channel::AppScope,
        route: Option<crate::channel::routed::Route>,
    ) -> Result<crate::ChannelHandle> {
        // A full window of data plus the acknowledgements for our own.
        let depth = 2 * usize::from(self.runtime.budget.channel_window);
        let route = route.map(|route| (route, depth));
        self.lock()?.host.open_route(peer, scope, route)
    }
}

/// A peer selected from this network's authenticated roster.
#[derive(Clone)]
pub struct Peer {
    pub(crate) network: LeyNet,
    pub(crate) id: Id,
}
impl Peer {
    /// Both identities that stored work belongs to. A device paired here is in
    /// the profile. Another member is in the owner's authenticated list.
    pub(crate) fn job_scope(&self) -> Result<(String, String, String)> {
        let state = self.network.lock()?;
        if state.store.pending.contains(&self.id) {
            return Err(Error::Denied);
        }
        let paired = state.host.profiles().peers().iter();
        let card = match paired
            .filter(|c| crate::mesh::contact_id(c) == Some(self.id))
            .map(|c| c.access.service().then(|| c.card.clone()))
            .next()
        {
            Some(card) => card.ok_or(Error::Denied)?,
            None => state.host.service_card(self.id)?,
        };
        Ok((
            state.store.namespace.clone(),
            state.host.key_handle()?.contact(),
            card,
        ))
    }
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn status(&self) -> Result<Status> {
        self.network.lock()?.host.peer_status(self.id)
    }
    pub(crate) fn online_revision(&self) -> Result<Option<u64>> {
        self.network.lock()?.host.online_revision(self.id)
    }
    pub fn channel(&self, name: &str) -> ChannelBuilder {
        ChannelBuilder {
            peer: self.clone(),
            name: name.into(),
            kind: ChannelKind::Messages,
            settings: Settings::default(),
        }
    }
    /// Open an independently ordered and flow-controlled stream. Both peers
    /// must select the same name and nonzero stream number.
    pub async fn open_stream(&self, name: &str, stream: u32) -> Result<MessageChannel> {
        MessageChannel::open_stream(self.clone(), name, stream).await
    }
    pub fn service(&self, name: &str) -> ChannelBuilder {
        ChannelBuilder {
            kind: ChannelKind::Service,
            ..self.channel(name)
        }
    }
}

impl Peer {
    /// A single request and response on an independently authorized service channel.
    /// Concurrent calls to the same service are rejected. A failed request is never replayed.
    pub async fn request(
        &self,
        name: &str,
        request: impl AsRef<[u8]>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let end = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or(Error::Configuration)?;
        let channel = tokio::time::timeout_at(end, self.service(name).reliable().ordered().open())
            .await
            .map_err(|_| Error::Expired)??;
        channel.send_with_deadline(request, end).await?;
        let response = tokio::time::timeout_at(end, channel.receive())
            .await
            .map_err(|_| Error::DeliveryUncertain)?
            .map_err(|_| Error::DeliveryUncertain)?;
        channel.close().await;
        Ok(response)
    }
    pub async fn serve_once<F, Fut>(&self, name: &str, f: F) -> Result<()>
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>>>,
    {
        let channel = self.service(name).reliable().ordered().open().await?;
        let reply = f(channel.receive().await?).await?;
        channel.send(reply).await?;
        channel.close().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builder_preserves_relay_fallback_before_config() -> Result<()> {
        let bad = LeyNet::builder()
            .identity(Identity::generate()?)
            .namespace("com.example.order")
            .storage(MemoryStorage::default())
            .meeting("meet.example.com")
            .relay_fallback("127.0.0.1:48774")
            .config(HostConfig::default())
            .build()
            .await;
        assert!(matches!(bad, Err(Error::Configuration)));

        let ok = LeyNet::builder()
            .identity(Identity::generate()?)
            .namespace("com.example.order")
            .storage(MemoryStorage::default())
            .meeting("meet.example.com")
            .relay_fallback("backup.example.com")
            .config(HostConfig::default())
            .build()
            .await?;
        ok.shutdown().await?;
        Ok(())
    }

    /// No firewall filters what stays inside the computer.
    struct Loopback;
    impl crate::LocalIpProvider for Loopback {
        fn local_ipv4(&self) -> Option<std::net::Ipv4Addr> {
            Some(std::net::Ipv4Addr::LOCALHOST)
        }
    }

    async fn device() -> Result<LeyNet> {
        leynet_core::simulation::allow_loopback_paths();
        let builder = LeyNet::builder()
            .identity(Identity::generate()?)
            .namespace("com.example.pair")
            .storage(MemoryStorage::default())
            .config(HostConfig {
                local_ip_provider: Arc::new(Loopback),
                ..HostConfig::default()
            });
        builder.build().await
    }

    /// Two networks, and how each sees the other.
    async fn pair() -> Result<((LeyNet, Peer), (LeyNet, Peer))> {
        let (owner, member) = tokio::try_join!(device(), device())?;
        let code = owner.invite_with_access(crate::mesh::Access::Full).await?;
        let code = PairCode::parse(code.expose().to_owned())?;
        let (to_member, to_owner) = tokio::try_join!(owner.accept(), member.pair(code))?;
        Ok(((owner, to_member), (member, to_owner)))
    }

    #[tokio::test]
    async fn a_waiting_call_hears_that_the_other_device_lost_it() -> Result<()> {
        let ((owner, to_member), (_member, to_owner)) = pair().await?;
        let mut service = owner.serve("slow").allow([to_member.id()]);
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok(request) = service.accept().await {
                match request.body.as_slice() {
                    b"wait" => held.push(request),
                    _ => request.respond(b"here").await?,
                }
            }
            Ok::<_, Error>(())
        });
        let client = to_owner.service_client("slow").await?;
        let hour = Duration::from_secs(3600);
        // Silence alone does not end a call.
        let mut call = client.call(b"wait", hour).await?;
        let quiet = tokio::time::timeout(Duration::from_secs(5), call.next());
        assert!(quiet.await.is_err());

        owner.lock()?.host.lose_channels()?;
        let started = std::time::Instant::now();
        let lost = tokio::time::timeout(Duration::from_secs(25), call.next()).await;
        assert!(
            matches!(lost, Ok(Err(Error::DeliveryUncertain))),
            "{lost:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(20));
        // The same client goes on.
        let mut again = client.call(b"again", hour).await?;
        assert_eq!(again.next().await?.as_deref(), Some(&b"here"[..]));
        assert_eq!(again.next().await?, None);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn a_service_for_one_device_also_says_what_it_lost() -> Result<()> {
        let ((owner, to_member), (_member, to_owner)) = pair().await?;
        let (listener, client) = tokio::try_join!(
            to_member.listen_service("slow"),
            to_owner.service_client("slow")
        )?;
        let mut listener = listener;
        let mut call = client.call(b"wait", Duration::from_secs(3600)).await?;
        let _held = listener.accept().await?;
        owner.lock()?.host.lose_channels()?;
        let lost = tokio::time::timeout(Duration::from_secs(25), call.next()).await;
        assert!(
            matches!(lost, Ok(Err(Error::DeliveryUncertain))),
            "{lost:?}"
        );
        let next = tokio::spawn(async move { listener.accept().await?.respond(b"here").await });
        let mut again = client.call(b"again", Duration::from_secs(20)).await?;
        assert_eq!(again.next().await?.as_deref(), Some(&b"here"[..]));
        assert_eq!(again.next().await?, None);
        next.await.map_err(|_| Error::State)?
    }

    #[tokio::test]
    async fn a_goodbye_counts_although_the_device_leaves_right_after_it() -> Result<()> {
        let owner = device().await?;
        let code = owner.invite_with_access(crate::mesh::Access::Full).await?;
        let code = PairCode::parse(code.expose().to_owned())?;
        let (opened, is_open) = std::sync::mpsc::channel();
        let (go_on, may_go_on) = std::sync::mpsc::channel();
        let member = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let member = device().await?;
                let channel = member.pair(code).await?.channel("notes").open().await?;
                opened.send(()).map_err(|_| Error::State)?;
                // Nothing here looks at the packets before all of them are there.
                may_go_on.recv().map_err(|_| Error::State)?;
                // Without the goodbye it would wait until the device comes back.
                tokio::time::timeout(Duration::from_secs(20), channel.receive())
                    .await
                    .map_err(|_| Error::Expired)?
            })
        });
        let channel = owner.accept().await?.channel("notes").open().await?;
        let is_open = tokio::task::spawn_blocking(move || is_open.recv()).await;
        is_open
            .map_err(|_| Error::State)?
            .map_err(|_| Error::State)?;
        channel.close().await;
        owner.shutdown().await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        go_on.send(()).map_err(|_| Error::State)?;
        let end = tokio::task::spawn_blocking(move || member.join()).await;
        let end = end.map_err(|_| Error::State)?.map_err(|_| Error::State)?;
        assert!(matches!(end, Err(Error::Unavailable)), "{end:?}");
        Ok(())
    }

    #[tokio::test]
    async fn the_relay_carries_what_a_broken_direct_path_cannot() -> Result<()> {
        let ((owner, peer), _member) = pair().await?;
        let direct = async {
            while !peer.status().is_ok_and(|s| s.online && !s.relayed) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), direct)
            .await
            .expect("no direct path");

        let scope = crate::channel::AppScope::from_wire_tag(77)?;
        let channel = owner.lock()?.host.open_channel(peer.id(), scope)?;
        channel.send_frame(b"over the direct path")?;
        owner.lock()?.host.break_direct()?;
        // LeyNet has not noticed yet, so this first tries the direct path.
        assert!(!peer.status()?.relayed);
        channel.send_frame(b"over the relay")?;
        Ok(())
    }

    fn old_device(n: u32) -> Result<(Id, String)> {
        let mut key = [7; 32];
        key[..4].copy_from_slice(&n.to_be_bytes());
        let old = Identity::from_secret(key)?;
        Ok((old.id, old.contact()))
    }

    /// Lists of 4,096 devices that left, and of 4,096 that may not come back.
    #[tokio::test]
    async fn an_owner_can_always_remove_a_device() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let path = folder.path().join("owner");
        let build = || {
            let builder = LeyNet::builder()
                .identity(Identity::from_secret([3; 32])?)
                .namespace("com.example.pair")
                .storage(FileStorage::open(&path)?);
            Ok::<_, Error>(builder.build())
        };
        let owner = build()?.await?;
        let mut peers = Vec::new();
        for _ in 0..4 {
            let member = device().await?;
            let code = owner.invite().await?;
            peers.push(tokio::try_join!(owner.accept(), member.pair(code))?.0.id());
        }
        let [first, second, third, last] = peers[..] else {
            return Err(Error::State);
        };
        let book = owner.recovery();
        book.stage("note", "notes", [first, second], b"text")
            .await?;
        let limit = storage::MAX_REVOKED as u32;
        let count = || Ok::<_, Error>(owner.lock()?.store.lifecycle.retired.len());
        owner.forget(first).await?;
        for n in 1..limit {
            let (id, card) = old_device(n)?;
            let retired = &mut owner.lock()?.store.lifecycle.retired;
            retired.insert(id.text(), card);
        }
        assert_eq!(count()?, storage::MAX_REVOKED);
        owner.forget(second).await?;
        owner.revoke(third).await?;
        assert_eq!(count()?, storage::MAX_REVOKED);
        // What is stored still needs these two.
        let named = |id: Id| {
            let state = owner.lock()?;
            Ok::<_, Error>(state.store.lifecycle.retired.contains_key(&id.text()))
        };
        assert!(named(first)? && named(second)? && named(third)?);
        assert!(owner.snapshot()?.running);

        // The other list has a limit that people can do something about.
        for n in 1..limit {
            owner.lock()?.store.revoked.insert(old_device(n)?.0);
        }
        assert!(matches!(owner.revoke(last).await, Err(Error::Capacity)));
        let snapshot = owner.snapshot()?;
        assert!(snapshot.running && snapshot.peers.len() == 1);
        let code = owner.invite().await?;
        let new = device().await?;
        let joining = tokio::spawn(async move { new.pair(code).await.map(drop) });
        let replaced = owner.review().await?.replace(last).await;
        assert!(matches!(replaced, Err(Error::Capacity)));
        joining.abort();
        assert!(owner.snapshot()?.running);
        owner.forget(last).await?;
        assert!(owner.snapshot()?.peers.is_empty());
        owner.shutdown().await?;
        assert_eq!(build()?.await?.revoked()?.len(), storage::MAX_REVOKED);
        Ok(())
    }

    /// A resident network has no storage. A write that fails would stop it.
    #[tokio::test]
    async fn a_network_without_storage_refuses_changes_and_goes_on() -> Result<()> {
        let ((owner, member), _other) = pair().await?;
        owner.lock()?.store.storage = None;
        let (book, id) = (owner.recovery(), member.id());
        let staged = book.stage("note", "notes", [id], b"text").await;
        assert!(matches!(staged, Err(Error::Denied)));
        assert!(matches!(owner.revoke(id).await, Err(Error::Denied)));
        let access = owner.set_member(id, "Guest", Access::Packets).await;
        assert!(matches!(access, Err(Error::Denied)));
        assert!(owner.snapshot()?.running);
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_call_ends_there_although_too_much_waits_here() -> Result<()> {
        let ((_owner, to_member), (member, to_owner)) = pair().await?;
        let (mut listener, client) = tokio::try_join!(
            to_member.listen_service("slow"),
            to_owner.service_client("slow")
        )?;
        let hour = Duration::from_secs(3600);
        let mut call = client.call(b"wait", hour).await?;
        let mut held = listener.accept().await?;
        // Other channels to this device use all places in the queue.
        let flow = member.runtime.flow(to_owner.id())?;
        let mut waiting = Vec::new();
        while let Ok(place) = flow.admit(Priority::Interactive) {
            waiting.push(place);
        }
        call.cancel();
        let early = tokio::time::timeout(Duration::from_millis(500), held.cancelled()).await;
        assert!(early.is_err());
        waiting.clear();
        let limit = Duration::from_secs(20);
        tokio::time::timeout(limit, held.cancelled())
            .await
            .map_err(|_| Error::Expired)?;
        // The channel is still the same one.
        let again = async {
            let mut call = client.call(b"again", limit).await?;
            let reply = call.next().await?;
            assert_eq!(call.next().await?, None);
            Ok::<_, Error>(reply)
        };
        let answer = async { listener.accept().await?.respond(b"here").await };
        let (reply, _) = tokio::try_join!(again, answer)?;
        assert_eq!(reply.as_deref(), Some(&b"here"[..]));
        Ok(())
    }

    #[tokio::test]
    async fn a_client_goes_on_after_a_reply_that_makes_no_sense() -> Result<()> {
        let ((_owner, to_member), (_member, to_owner)) = pair().await?;
        let serve = |probe| {
            let settings = Settings {
                passive: true,
                probe,
                ..Settings::default()
            };
            MessageChannel::configured(to_member.clone(), ChannelKind::Rpc, "odd", None, settings)
        };
        let (channel, client) = tokio::try_join!(serve(false), to_owner.service_client("odd"))?;
        let limit = Duration::from_secs(20);
        let call = |body: &'static [u8]| {
            let client = client.clone();
            async move {
                let mut stream = client.call(body, limit).await?;
                let reply = stream.next().await?;
                assert_eq!(stream.next().await?, None);
                Ok::<_, Error>(reply)
            }
        };
        let (lost, _) = tokio::join!(call(b"one"), async {
            channel.receive().await?;
            channel.send([9; 9]).await
        });
        assert!(matches!(lost, Err(Error::DeliveryUncertain)), "{lost:?}");
        // The client hangs up, and its next call opens a new channel.
        let ended = tokio::time::timeout(limit, channel.receive()).await;
        assert!(matches!(ended, Ok(Err(Error::Unavailable))), "{ended:?}");
        drop(channel);
        let answer = async {
            let channel = serve(true).await?;
            let request = channel.receive().await?;
            // The kind of the record, then the number of the call.
            for (kind, body) in [(2, &b"fine"[..]), (3, b"")] {
                let record = [&[kind], &request[1..9], body].concat();
                channel.send(record).await?;
            }
            Ok(channel)
        };
        let (reply, _channel) = tokio::try_join!(call(b"two"), answer)?;
        assert_eq!(reply.as_deref(), Some(&b"fine"[..]));
        Ok(())
    }

    /// Opens the name properly each time, and then sends what does not belong there.
    #[cfg(feature = "simulation")]
    async fn misbehave(peer: Peer, kind: ChannelKind, name: &str) -> Result<()> {
        use crate::channel::{
            named::Binding,
            routed::{Datagram, Event, Exchange},
        };
        let binding = Binding::new(kind, name, None)?;
        let update = Datagram {
            sequence: 1,
            expires_ms: 0,
            payload: b"x",
        };
        let (update, now) = (update.encode()?, || tokio::time::Instant::now().into_std());
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let network = &peer.network;
            let Ok(handle) = network.channel(peer.id, binding.scope(), Some(binding.route()))
            else {
                continue;
            };
            let mut exchange = Exchange::new(binding.route())?;
            while !exchange.settled() {
                if let Some(hello) = exchange.poll(now()) {
                    handle.send_frame(&hello)?;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                while let Ok(crate::ChannelInbound::Frame { body, .. }) =
                    handle.recv_timeout(Duration::ZERO)
                {
                    match exchange.receive(&body, now())? {
                        Event::Reply(answer) | Event::Established(answer) => {
                            handle.send_frame(&answer)?
                        }
                        _ => {}
                    }
                }
            }
            handle.send_frame(&exchange.frame(&update)?)?;
        }
    }

    #[cfg(feature = "simulation")]
    fn three_devices() -> Result<simulation::Lab> {
        let keys = [71, 72, 73].map(|n| Identity::from_secret([n; 32]));
        simulation::Lab::new(keys.into_iter().collect::<Result<_>>()?, 5)
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn a_faulty_device_does_not_end_a_topic_for_the_others() -> Result<()> {
        let mut lab = three_devices()?;
        lab.advance(Duration::from_secs(2)).await?;
        let ids = [lab.peer(0, 1)?.id(), lab.peer(0, 2)?.id()];
        let topic = lab.host(0)?;
        let topic = topic.broadcast("docs", ids, MemoryStorage::default());
        let topic = topic.await?;
        let serving = topic.clone();
        let running = tokio::spawn(async move { serving.run().await });
        let service = "leynet.broadcast.v1.docs";
        let faulty = misbehave(lab.peer(2, 0)?, ChannelKind::Rpc, service);
        let faulty = tokio::spawn(faulty);
        lab.advance(Duration::from_secs(20)).await?;
        assert!(!running.is_finished(), "{:?}", running.await);
        let reader = lab.peer(1, 0)?;
        let read = async {
            let client = reader.broadcast_client("docs").await?;
            assert_eq!(client.send("edit", b"first").await?, 1);
            client.next().await
        };
        let row = lab.run_until(Duration::from_secs(20), read).await?;
        assert_eq!(row.ok_or(Error::State)?.payload, b"first");
        assert!(!running.is_finished() && !faulty.is_finished());
        running.abort();
        faulty.abort();
        Ok(())
    }

    #[cfg(feature = "simulation")]
    #[tokio::test(start_paused = true)]
    async fn a_faulty_device_does_not_end_recovery_for_the_others() -> Result<()> {
        let mut lab = three_devices()?;
        lab.advance(Duration::from_secs(2)).await?;
        let (good, bad) = (lab.peer(0, 1)?.id(), lab.peer(0, 2)?.id());
        let network = lab.host(0)?;
        let book = network.recovery();
        drop(book.stage("note", "notes", [good, bad], b"text").await?);
        let faulty = misbehave(lab.peer(2, 0)?, ChannelKind::Messages, "notes");
        let faulty = tokio::spawn(faulty);
        let inbox = lab.peer(1, 0)?.channel("notes");
        let pass =
            async { tokio::try_join!(inbox.accept(), book.resume_safe(Duration::from_secs(10))) };
        let (inbox, results) = lab.run_until(Duration::from_secs(30), pass).await?;
        assert_eq!(inbox.receive().await?, b"text");
        assert_eq!(results[0].outcome, RecoveryOutcome::Deferred);
        let receipt = book.publication("note").await?.receipt();
        assert_eq!(receipt.recipients[&good.text()], Delivery::Acknowledged);
        assert_eq!(receipt.recipients[&bad.text()], Delivery::Pending);
        assert!(!faulty.is_finished());
        faulty.abort();
        Ok(())
    }

    #[test]
    fn pair_code_renders_unicode_qr() -> Result<()> {
        let code = PairCode::parse("lyn1/meet.example.com/12345678".into())?;
        let qr = code.qr_unicode()?;
        assert!(qr.lines().count() >= 15);
        assert!(qr.chars().any(|c| matches!(c, '▀' | '▄' | '█')));
        Ok(())
    }
}

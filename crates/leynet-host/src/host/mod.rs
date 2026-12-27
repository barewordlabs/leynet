//! Strongly typed embeddable LeyNet v1 peer [`Host`].
//!
//! A stopped host retains profile approvals in memory but owns zero sockets,
//! Noise sessions, virtual interfaces, or service gateways.

mod channels;
mod directory;
mod pacer;
mod paths;
pub mod portmap;
mod rooms;
mod worker;
pub use directory::{DIRECTORY_BYTES, SavedDirectory};
pub use worker::DatagramCarrier;

use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use crate::profiles::Root;
use leynet_core::channel::AppScope;
use leynet_core::config::{AddressPlan, DEFAULT_MESH_UDP_PORT, MeshConfig, PortPlan};
use leynet_core::identity::{Id, Identity, KeyHandle, format_contact_card};

use leynet_core::mesh::{Access, Contact, DirectoryState, LIMIT, Layer, Mesh, Status, contact_id};
use leynet_core::pass::MeetingPass;
#[cfg(feature = "psk-gateway")]
use leynet_core::psk_rpc;
use leynet_core::rendezvous::{SelectorPolicy, validate_endpoint};
use leynet_core::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) use worker::{Allowed, Doorbell};
pub use worker::{ChannelHandle, ChannelInbound};

use crate::Fence;
use crate::network::Network;
pub use leynet_core::mesh::HostPolicy;

/// IP payload bytes since this worker started, excluding transport overhead,
/// handshakes, control traffic and application channels.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrierBytes {
    pub direct_tx: u64,
    pub direct_rx: u64,
    pub relay_tx: u64,
    pub relay_rx: u64,
}

use crate::invite::{DEFAULT_INVITE_TTL, Invitation, claim_invite_on};
use crate::meeting::{self, Entry};
use crate::platform::{LocalIpProvider, PacketDevice, RouteTableIpProvider};
#[cfg(feature = "psk-gateway")]
use crate::platform::{LocalServiceEndpoint, ServiceTransport, in_process_service_channel};
use crate::profiles::{Profile, Profiles};
use worker::Worker;

/// Default maximum `LNS1` plaintext payload length (`1171` bytes).
pub const DEFAULT_MAX_PSK_BODY: usize = 1171;
/// Default maximum concurrent in-flight `LNS1` exchanges.
pub const DEFAULT_MAX_PSK_INFLIGHT: usize = 16;

/// Application-supplied runtime configuration for [`Host`].
#[derive(Clone)]
pub struct HostConfig {
    pub policy: HostPolicy,
    pub network: Option<Arc<dyn crate::NetworkIo>>,
    pub interests: Option<Arc<crate::mesh::Interests>>,
    pub transport: Option<Arc<dyn crate::DatagramCarrier>>,
    pub path_policy: Arc<dyn crate::PathPolicy>,
    pub address_plan: AddressPlan,
    pub port_plan: PortPlan,
    pub app_domain: [u8; 8],
    /// Where a managed network asks for this device's public UDP address, as
    /// `host:port`. `None` asks the meeting point itself on port 3478 when it
    /// has a host name. An empty string only uses local addresses.
    pub stun: Option<String>,
    /// Independent backup meeting point for already enrolled data sessions.
    /// Configure the same pair at both ends. Invitations stay on the primary.
    pub relay_fallback: Option<String>,
    /// Lets this device use a meeting point that does not serve everybody. Its operator
    /// issues passes. One of two devices needs one, and whoever invites others. The
    /// backup gets it, too. Nobody else does, and it never goes over a network without
    /// TLS, so a meeting point that is named by address does not get it.
    pub meeting_pass: Option<MeetingPass>,
    /// Match the meeting switch's per-leg wire budget. Direct UDP is unaffected.
    pub relay_bytes_per_second: u32,
    pub local_discovery: bool,
    /// Probe the local LAN gateway using PCP, NAT-PMP, or UPnP-IGD to map the
    /// managed UDP port for direct paths. Disabled by default.
    pub port_mapping: bool,
    /// Owner setting. How long members keep the last directory, their direct
    /// paths and their own meeting rooms after losing this owner. Zero ends a
    /// managed network with its owner. See [`MeshConfig::offline_window`].
    pub offline_window: Duration,
    pub local_ip_provider: Arc<dyn LocalIpProvider>,
    pub max_psk_body: usize,
    pub max_psk_inflight: usize,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            policy: HostPolicy::Standard,
            network: None,
            interests: None,
            transport: None,
            path_policy: Arc::new(crate::PreferResponsive),
            address_plan: AddressPlan::default(),
            port_plan: PortPlan::default(),
            app_domain: [0u8; 8],
            stun: None,
            relay_fallback: None,
            meeting_pass: None,
            relay_bytes_per_second: crate::meeting::Limits::default().bytes_per_second,
            local_discovery: false,
            port_mapping: false,
            offline_window: Duration::ZERO,
            local_ip_provider: Arc::new(RouteTableIpProvider),
            max_psk_body: DEFAULT_MAX_PSK_BODY,
            max_psk_inflight: DEFAULT_MAX_PSK_INFLIGHT,
        }
    }
}

impl HostConfig {
    /// Check a meeting point together with [`Self::relay_fallback`].
    pub fn validate_meeting(&self, primary: &str) -> Result<()> {
        validate_endpoint(primary)?;
        if let Some(backup) = &self.relay_fallback {
            validate_endpoint(backup)?;
            // Hostnames require TLS. A LAN socket address cannot replace one.
            if primary.eq_ignore_ascii_case(backup)
                || (primary.parse::<SocketAddr>().is_err() && backup.parse::<SocketAddr>().is_ok())
            {
                return Err(Error::Configuration);
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(endpoint) = &self.relay_fallback {
            validate_endpoint(endpoint)?;
        }
        self.address_plan.validate()?;
        self.port_plan.validate()?;
        if let Some(stun) = self.stun.as_deref().filter(|s| !s.is_empty()) {
            validate_stun_endpoint(stun)?;
        }
        if !(16384..=268_435_456).contains(&self.relay_bytes_per_second)
            || self.max_psk_body == 0
            || self.max_psk_body > DEFAULT_MAX_PSK_BODY
            || !(1..=64).contains(&self.max_psk_inflight)
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    pub(crate) fn entry(&self) -> Entry {
        Entry {
            network: Network(self.network.clone()),
            pass: self.meeting_pass.clone(),
        }
    }

    pub fn mesh_config(&self, relay: bool) -> MeshConfig {
        MeshConfig {
            address_plan: self.address_plan.clone(),
            port_plan: self.port_plan,
            app_domain: self.app_domain,
            relay,
            local_discovery: self.local_discovery,
            offline_window: self.offline_window,
        }
    }
}

/// Role inside a managed switched network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagedRole {
    Owner,
    Member,
}

/// Runtime startup options for [`Host::start`] / [`Host::start_switched`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub port: u16,
    #[serde(default)]
    pub relay: bool,
    #[serde(default)]
    pub ipv6: bool,
    pub gateway: Option<SocketAddr>,
    pub layer: Option<Layer>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            port: DEFAULT_MESH_UDP_PORT,
            relay: false,
            ipv6: false,
            gateway: None,
            layer: None,
        }
    }
}

/// [`DirectoryState`] in whole seconds for status output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DirectoryStatus {
    /// This node owns its roster, or the owner is connected.
    Current,
    /// The owner is away. Members keep working for this long.
    Offline { remaining_seconds: u64 },
    /// Waiting for the owner. Only the owner is reachable.
    #[default]
    Missing,
}

/// Why a meeting point turned a device away. See [`HostConfig::meeting_pass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeetingRefusal {
    /// Neither this device nor the other one has a pass.
    PassMissing,
    /// The pass is over, was withdrawn or is unknown there, or too many use it.
    PassRefused,
}

impl From<DirectoryState> for DirectoryStatus {
    fn from(state: DirectoryState) -> Self {
        match state {
            DirectoryState::Current => Self::Current,
            DirectoryState::Offline { remaining } => Self::Offline {
                remaining_seconds: remaining.as_secs(),
            },
            DirectoryState::Missing => Self::Missing,
        }
    }
}

/// Default owner setting for application networks and `leynetd`.
pub const DEFAULT_OFFLINE_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// Non-secret observable state snapshot of a [`Host`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub reconnecting: bool,
    pub owner: Option<bool>,
    /// Whether the managed directory is current, or how long it still lasts.
    #[serde(default)]
    pub directory: DirectoryStatus,
    pub meeting: Option<String>,
    /// Why the meeting point does not connect this device. Direct connections and
    /// others that exist go on.
    #[serde(default)]
    pub meeting_refusal: Option<MeetingRefusal>,
    pub inviting: bool,
    pub switched: bool,
    pub network: String,
    pub networks: Vec<String>,
    pub id: String,
    pub card: String,
    pub address: String,
    pub ipv6: String,
    pub mac: String,
    pub peers: Vec<Status>,
    pub running: bool,
    pub options: Option<Options>,
    pub interface: Option<String>,
    pub forwarded: u64,
    pub dropped: u64,
}

struct ActiveMemberInvite {
    invitation: Invitation<KeyHandle>,
    access: Access,
}

/// An invitation that the meeting point does not know yet. To ask it can take
/// seconds, so that needs no host. Whoever holds a lock for the host can let go of
/// it meanwhile, and [`Host::install_invite`] checks again.
pub(crate) struct Offer {
    endpoint: String,
    app_domain: [u8; 8],
    purpose: u8,
    policy: SelectorPolicy,
    identity: KeyHandle,
    entry: Entry,
    access: Access,
    /// The network that comes into being with this invitation.
    created: Option<Profile>,
}

pub(crate) struct Offered {
    invite: ActiveMemberInvite,
    created: Option<Profile>,
}

impl Offer {
    /// Reserve a code at the meeting point.
    pub(crate) fn reserve(self) -> Result<(Offered, String)> {
        let (invitation, code) = Invitation::start_on(
            self.endpoint,
            self.app_domain,
            self.purpose,
            self.policy,
            (self.identity.public_key(), self.identity),
            DEFAULT_INVITE_TTL,
            self.entry,
        )?;
        let invite = ActiveMemberInvite {
            invitation,
            access: self.access,
        };
        let created = self.created;
        Ok((Offered { invite, created }, code))
    }
}

/// A device on its way into a network. The owner may want to ask somebody first,
/// so that needs no host either.
pub(crate) struct Joining {
    meeting: String,
    app_domain: [u8; 8],
    code: Zeroizing<String>,
    purpose: u8,
    public_key: [u8; 32],
    network: Network,
    access: Access,
    profile: Profile,
}

impl Joining {
    /// Use the code. After this the owner takes this device for a member.
    pub(crate) fn claim(mut self) -> Result<Profile> {
        let pair = claim_invite_on(
            &self.meeting,
            self.app_domain,
            std::mem::take(&mut *self.code),
            self.purpose,
            self.public_key,
            self.network,
        )?;
        let owner = default_contact(pair.peer, "Owner", self.access);
        self.profile.join(owner, self.meeting);
        Ok(self.profile)
    }
}

pub struct Host {
    initial_paths: Arc<dyn crate::PathPolicy>,
    pub(crate) preferences: crate::PathPreferences,
    on_demand: bool,
    config: HostConfig,
    fence: Fence,
    key: Arc<Root>,
    profiles: Profiles,
    running: Option<Worker>,
    invitation: Option<ActiveMemberInvite>,
    station: Option<meeting::Server>,
    // Survives stop and start, so a network change never waits for the owner.
    resume: Option<SavedDirectory>,
}

impl Host {
    /// Construct a standalone host with default LeyNet addressing and ports.
    pub fn new(key: [u8; 32], contacts: Vec<Contact>) -> Result<Self> {
        Self::with_config(key, contacts, HostConfig::default())
    }

    /// Construct a standalone host with explicit [`HostConfig`].
    pub fn with_config(key: [u8; 32], contacts: Vec<Contact>, config: HostConfig) -> Result<Self> {
        Self::restore(key, Profiles::personal(contacts), config)
    }

    /// Restore a multi-profile host from a persisted [`Profiles`] store.
    pub fn restore(key: [u8; 32], profiles: Profiles, config: HostConfig) -> Result<Self> {
        Self::restore_with(
            Arc::new(Root::Software(Zeroizing::new(key))),
            profiles,
            config,
        )
    }

    pub(crate) fn restore_with(
        key: Arc<Root>,
        profiles: Profiles,
        config: HostConfig,
    ) -> Result<Self> {
        if profiles.dedicated() {
            return Err(Error::Denied);
        }
        Self::open(key, profiles, config, Fence::default())
    }

    /// Construct a single-purpose leased resident owner host (`resident` feature).
    #[cfg(feature = "resident")]
    pub fn resident(
        key: [u8; 32],
        profiles: Profiles,
        config: HostConfig,
        fence: Fence,
    ) -> Result<Self> {
        if !profiles.dedicated() || !fence.valid() {
            return Err(Error::Denied);
        }
        Self::open(
            Arc::new(Root::Software(Zeroizing::new(key))),
            profiles,
            config,
            fence,
        )
    }

    fn open(key: Arc<Root>, profiles: Profiles, config: HostConfig, fence: Fence) -> Result<Self> {
        config.validate()?;
        profiles.validate_with(&key, &config.mesh_config(false))?;
        Ok(Self {
            initial_paths: config.path_policy.clone(),
            preferences: Default::default(),
            config,
            fence,
            key,
            profiles,
            on_demand: false,
            running: None,
            invitation: None,
            station: None,
            resume: None,
        })
    }

    /// A copy of the owner's directory worth keeping for a restart. Present
    /// only on a member whose owner publishes an offline window.
    pub fn directory(&self) -> Result<Option<SavedDirectory>> {
        let Some(worker) = &self.running else {
            return Ok(None);
        };
        let (state, records) = worker.directory()?;
        Ok(records
            .zip(self.profiles.peers().first().and_then(contact_id))
            .and_then(|(records, owner)| SavedDirectory::capture(owner, state, records)))
    }

    pub(crate) fn directory_window(&self) -> Result<Duration> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .directory_window()
    }

    /// How current the managed directory is.
    pub fn directory_state(&self) -> Result<DirectoryState> {
        self.running.as_ref().ok_or(Error::State)?.directory_state()
    }

    /// Resume the next managed start from a saved directory if the owner is
    /// away. A copy from another owner, or past its window, is ignored.
    pub fn resume_directory(&mut self, saved: SavedDirectory) -> Result<()> {
        if self.running.is_some() {
            return Err(Error::State);
        }
        self.resume = Some(saved);
        Ok(())
    }

    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    pub fn path_usage(&self) -> Result<crate::PathUsage> {
        self.running
            .as_ref()
            .map(|w| w.path_usage())
            .transpose()
            .map(Option::unwrap_or_default)
    }

    pub fn profiles(&self) -> &Profiles {
        &self.profiles
    }

    pub fn identity(&self) -> Result<Identity> {
        match self.key.as_ref() {
            Root::Software(root) => self.profiles.identity(root),
            Root::External(..) => Err(Error::Denied),
        }
    }

    /// Resolve the active identity without exporting key material.
    pub fn key_handle(&self) -> Result<KeyHandle> {
        self.profiles.handle(&self.key)
    }

    pub fn local_id(&self) -> Result<Id> {
        Ok(self.key_handle()?.id)
    }

    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    pub fn is_inviting(&self) -> bool {
        self.invitation
            .as_ref()
            .is_some_and(|inv| !inv.invitation.expired())
    }

    pub fn fence_valid(&self) -> bool {
        self.fence.valid()
    }

    /// Use only platform-provided LAN sightings for addressless contacts instead
    /// of emitting IPv4 UDP broadcasts.
    pub fn with_local_discovery(mut self) -> Self {
        self.config.local_discovery = true;
        self
    }

    /// Replace [`HostConfig::stun`] while stopped.
    pub fn set_stun(&mut self, endpoint: Option<String>) -> Result<()> {
        if self.running.is_some() {
            return Err(Error::State);
        }
        if let Some(s) = endpoint.as_deref().filter(|s| !s.is_empty()) {
            validate_stun_endpoint(s)?;
        }
        self.config.stun = endpoint;
        Ok(())
    }

    /// Resolve a meeting endpoint, lazily starting an in-process LAN switch on
    /// `config.port_plan.switch_ws` when `endpoint` is empty.
    pub fn ensure_meeting(&mut self, endpoint: &str) -> Result<String> {
        if !endpoint.is_empty() {
            self.config.validate_meeting(endpoint)?;
            return Ok(endpoint.to_owned());
        }
        if self.config.network.is_some() || self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        if self.station.is_none() {
            let port = self.config.port_plan.switch_ws;
            self.station = Some(meeting::Server::bind(([0, 0, 0, 0], port).into())?);
        }
        Ok(format!("127.0.0.1:{}", self.config.port_plan.switch_ws))
    }

    fn check_fence(&mut self) -> Result<()> {
        if !self.fence.valid() || !Network(self.config.network.clone()).valid() {
            self.stop();
            return Err(Error::State);
        }
        if self
            .invitation
            .as_ref()
            .is_some_and(|inv| inv.invitation.expired())
        {
            self.invitation = None;
        }
        Ok(())
    }

    pub fn release_station(&mut self) {
        self.maybe_release_station();
    }

    fn maybe_release_station(&mut self) {
        if self.running.is_none() && self.invitation.is_none() {
            self.station = None;
        }
    }

    pub(crate) fn set_path_preferences(
        &mut self,
        preferences: crate::PathPreferences,
    ) -> Result<()> {
        let policy = preferences.compose(self.initial_paths.clone())?;
        if let Some(worker) = &self.running {
            worker.set_transport(self.config.transport.clone(), policy.clone())?;
        }
        self.config.path_policy = policy;
        self.preferences = preferences;
        Ok(())
    }
    pub(crate) fn set_transport(&mut self, port: Option<Arc<dyn DatagramCarrier>>) -> Result<()> {
        if let Some(worker) = &self.running {
            worker.set_transport(port.clone(), self.config.path_policy.clone())?;
        }
        self.config.transport = port;
        Ok(())
    }
    pub(crate) fn set_interests(&mut self, graph: Arc<crate::mesh::Interests>) -> Result<()> {
        if !self.profiles.group().is_some_and(|g| g.owner) {
            return Err(Error::Denied);
        }
        if let Some(worker) = &self.running {
            worker.set_interests(graph.clone())?;
        }
        self.config.interests = Some(graph);
        Ok(())
    }
    pub(crate) fn set_on_demand(&mut self, enabled: bool) -> Result<()> {
        if let Some(worker) = &self.running {
            worker.set_on_demand(enabled)?;
        }
        self.on_demand = enabled;
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn lose_channels(&self) -> Result<()> {
        self.running.as_ref().ok_or(Error::State)?.lose_channels()
    }
    #[cfg(test)]
    pub(crate) fn break_direct(&self) -> Result<()> {
        self.running.as_ref().ok_or(Error::State)?.break_direct()
    }
    /// Like [`Self::peer_status`], for the check that every message needs.
    pub(crate) fn online_revision(&self, peer: Id) -> Result<Option<u64>> {
        match &self.running {
            Some(worker) => worker.online_revision(peer),
            None => Ok(None),
        }
    }

    pub(crate) fn peer_status(&self, peer: Id) -> Result<leynet_core::mesh::Status> {
        if let Some(worker) = &self.running {
            return worker.peer_status(peer);
        }
        let id = peer.text();
        let peers = self.snapshot()?.peers;
        peers.into_iter().find(|p| p.id == id).ok_or(Error::NoRoute)
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        let me = self.key_handle()?;
        let id = me.id;
        let plan = &self.config.address_plan;
        let (peers, forwarded, dropped) = match &self.running {
            Some(worker) => worker.status()?,
            None => (
                Mesh::new(
                    self.key_handle()?,
                    self.profiles.peers().to_vec(),
                    self.config.mesh_config(false),
                )?
                .status(Instant::now()),
                0,
                0,
            ),
        };
        let reconnecting = self.running.is_some()
            && self.profiles.group().is_some_and(|g| !g.owner)
            && !peers.iter().any(|peer| peer.via.is_none() && peer.online);
        let directory = match &self.running {
            Some(worker) => worker.directory_state()?.into(),
            None => DirectoryStatus::default(),
        };
        Ok(Snapshot {
            directory,
            reconnecting,
            owner: self.profiles.group().map(|g| g.owner),
            meeting: self.profiles.group().map(|g| g.meeting.clone()),
            meeting_refusal: match &self.running {
                Some(worker) => worker.meeting_refusal()?,
                None => None,
            },
            inviting: self.is_inviting(),
            switched: self.running.as_ref().is_some_and(Worker::switched),
            network: self.profiles.name(),
            networks: self.profiles.names(),
            id: id.text(),
            card: me.contact(),
            address: plan.ipv4_of(id).to_string(),
            ipv6: plan.ipv6_of(id).to_string(),
            mac: plan.hardware_of(id),
            peers,
            forwarded,
            dropped,
            running: self.running.is_some(),
            options: self.running.as_ref().map(|w| w.options),
            interface: self.running.as_ref().and_then(|w| w.interface.clone()),
        })
    }

    pub(crate) fn switch_carrier(&mut self, next: Arc<dyn DatagramCarrier>) -> Result<()> {
        self.check_fence()?;
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .switch_carrier(next)
    }
    pub(crate) fn start_carrier(&mut self, port: Arc<dyn DatagramCarrier>) -> Result<()> {
        self.check_fence()?;
        if self.running.is_some()
            || self.config.policy != HostPolicy::Standard
            || self.profiles.group().is_some()
            || self.config.network.is_some()
        {
            return Err(Error::Denied);
        }
        let node = Mesh::new(
            self.key_handle()?,
            self.profiles.peers().to_vec(),
            self.config.mesh_config(false),
        )?;
        self.running = Some(Worker::external(node, port, &self.config));
        Ok(())
    }

    pub(crate) fn step(&self, incoming: Option<(SocketAddr, Vec<u8>)>) -> Result<()> {
        self.running.as_ref().ok_or(Error::State)?.step(incoming)
    }

    #[cfg(feature = "simulation")]
    pub(crate) fn simulated_reset(&self, id: Id) -> Result<()> {
        self.running.as_ref().ok_or(Error::State)?.reset(id)
    }

    pub fn start(&mut self, options: Options) -> Result<()> {
        self.start_internal(options, None)
    }

    pub fn start_with_device(
        &mut self,
        options: Options,
        device: Box<dyn PacketDevice>,
    ) -> Result<()> {
        self.start_internal(options, Some(device))
    }

    fn start_internal(
        &mut self,
        options: Options,
        device: Option<Box<dyn PacketDevice>>,
    ) -> Result<()> {
        self.check_fence()?;
        if self.running.is_some() {
            return Err(Error::State);
        }
        if let Some(group) = self.profiles.group() {
            let role = if group.owner {
                ManagedRole::Owner
            } else {
                ManagedRole::Member
            };
            let meeting = group.meeting.clone();
            let endpoint = self.ensure_meeting(&meeting)?;
            return self.start_switched_internal(options, &endpoint, Some(role), device);
        }
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        let node = Mesh::new(
            self.key_handle()?,
            self.profiles.peers().to_vec(),
            self.config.mesh_config(options.relay),
        )?;
        self.running = Some(Worker::start(node, options, None, device, &self.config)?);
        Ok(())
    }

    pub fn start_switched(
        &mut self,
        options: Options,
        endpoint: &str,
        role: Option<ManagedRole>,
    ) -> Result<()> {
        self.start_switched_internal(options, endpoint, role, None)
    }

    pub fn start_switched_with_device(
        &mut self,
        options: Options,
        endpoint: &str,
        role: Option<ManagedRole>,
        device: Box<dyn PacketDevice>,
    ) -> Result<()> {
        self.start_switched_internal(options, endpoint, role, Some(device))
    }

    fn start_switched_internal(
        &mut self,
        mut options: Options,
        endpoint: &str,
        role: Option<ManagedRole>,
        device: Option<Box<dyn PacketDevice>>,
    ) -> Result<()> {
        self.check_fence()?;
        let is_owner = role == Some(ManagedRole::Owner);
        if self.running.is_some()
            || (self.profiles.peers().is_empty() && !is_owner)
            || options.ipv6
            || (options.relay && !is_owner)
        {
            return Err(Error::State);
        }
        validate_endpoint(endpoint)?;
        let identity = self.key_handle()?;
        let mut contacts = self.profiles.peers().to_vec();
        if contacts
            .iter()
            .any(|c| c.endpoint.is_some() || c.via.is_some() || c.meet.is_some())
        {
            return Err(Error::Denied);
        }
        if self.config.policy != HostPolicy::Standard {
            let group = self.profiles.group().ok_or(Error::Denied)?;
            if role.is_none()
                || group.owner != is_owner
                || group.meeting != endpoint
                || options.relay
                || options.layer.is_some()
                || options.gateway.is_some()
                || device.is_some()
                || self.invitation.is_some()
            {
                return Err(Error::Denied);
            }
        }
        let switch_marker = self.config.port_plan.switch_marker();
        for peer in &mut contacts {
            peer.endpoint = Some(switch_marker);
        }
        options.relay = is_owner && self.config.policy == HostPolicy::Standard;
        options.port = 0;
        let mut node = Mesh::new(identity, contacts, self.config.mesh_config(options.relay))?;
        match role {
            Some(ManagedRole::Owner) => {
                node.set_managed_owner()?;
                if let Some(graph) = &self.config.interests {
                    node.set_interests(Some(graph.clone()))?;
                }
            }
            Some(ManagedRole::Member) => {
                let owner_id = contact_id(&self.profiles.peers()[0]).ok_or(Error::Denied)?;
                node.set_managed_member(owner_id)?;
                if let Some(saved) = self.resume.as_ref().filter(|s| s.owner() == owner_id) {
                    let _ = node.restore_directory(saved.records(), saved.age(), Instant::now());
                }
                node.set_on_demand(self.on_demand);
            }
            None => {}
        }
        if self.config.policy != HostPolicy::Standard {
            node.restrict_pair(self.config.policy)?;
        }
        let channels = channels::Channels::start(
            &self.key_handle()?,
            self.profiles.peers(),
            endpoint,
            &self.config,
            self.fence.clone(),
        )?;
        self.running = Some(Worker::start(
            node,
            options,
            Some(channels),
            device,
            &self.config,
        )?);
        Ok(())
    }

    /// Snapshot actual packet carrier totals for this worker.
    pub fn carrier_bytes(&self) -> Result<CarrierBytes> {
        self.running.as_ref().ok_or(Error::State)?.carrier_bytes()
    }

    /// True only for an authorized, live direct path to a pinned IP peer.
    pub fn direct_ready(&self) -> Result<bool> {
        self.running.as_ref().ok_or(Error::State)?.direct_ready()
    }

    pub(crate) fn replace_network(&mut self, io: Arc<dyn crate::NetworkIo>) {
        self.config.network = Some(io);
    }
    /// Announce a deliberate stop. Drain afterwards to flush relay legs.
    pub(crate) fn farewell(&self) {
        if let Some(worker) = &self.running {
            worker.farewell();
        }
    }
    pub(crate) fn unmap(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.running.as_ref()?.unmap()
    }

    pub(crate) fn drain(&self) -> Option<impl Future<Output = ()> + Send + 'static + use<>> {
        self.running.as_ref()?.drain()
    }

    pub fn stop(&mut self) {
        if let Ok(Some(saved)) = self.directory() {
            self.resume = Some(saved);
        }
        self.running = None;
        self.invitation = None;
        self.station = None;
    }

    pub fn select_profile(
        &mut self,
        name: String,
        create: bool,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Snapshot> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.check_fence()?;
        if self.running.is_some() || self.invitation.is_some() {
            return Err(Error::State);
        }
        self.profiles.retain_slots(&self.key)?;
        let mut profiles = self.profiles.clone();
        profiles.select(name, create)?;
        profiles.validate_with(&self.key, &self.config.mesh_config(false))?;
        persist(&profiles)?;
        self.station = None;
        self.profiles = profiles;
        self.snapshot()
    }

    pub fn leave_profile(
        &mut self,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Snapshot> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.check_fence()?;
        if self.running.is_some() || self.invitation.is_some() || self.profiles.group().is_none() {
            return Err(Error::State);
        }
        let mut profiles = self.profiles.clone();
        profiles.remove_selected()?;
        persist(&profiles)?;
        self.stop();
        self.profiles = profiles;
        self.snapshot()
    }

    // Change the selected role without moving or resolving a different key slot.
    pub(crate) fn change_role(
        &mut self,
        owner: bool,
        peers: Vec<Contact>,
        interests: Option<Arc<crate::Interests>>,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<()> {
        self.check_fence()?;
        let mut profiles = self.profiles.clone();
        let meeting = profiles.group().ok_or(Error::Denied)?.meeting.clone();
        profiles.set_peers(peers);
        profiles.manage(owner, meeting);
        profiles.validate_with(&self.key, &self.config.mesh_config(false))?;
        persist(&profiles)?;
        self.stop();
        self.config.interests = interests;
        self.profiles = profiles;
        Ok(())
    }

    fn save_peers(
        &mut self,
        next: Vec<Contact>,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<()> {
        let cfg = self.config.mesh_config(false);
        Mesh::new(self.key_handle()?, next.clone(), cfg.clone())?;
        let mut profiles = self.profiles.clone();
        profiles.set_peers(next);
        profiles.validate_with(&self.key, &cfg)?;
        if let Err(error) = persist(&profiles) {
            // Fail closed when removing or tightening a permission could not be persisted.
            if self.profiles.peers().iter().any(|old| {
                !profiles
                    .peers()
                    .iter()
                    .any(|p| p.card == old.card && p.access == old.access)
            }) {
                self.stop();
            }
            return Err(error);
        }
        self.profiles = profiles;
        if let Some(worker) = &self.running
            && self.profiles.group().is_some_and(|g| g.owner)
            && let Err(error) = worker.replace_members(self.key_handle()?, self.profiles.peers())
        {
            self.stop();
            return Err(error);
        }
        Ok(())
    }

    pub fn trust_contact(
        &mut self,
        contact: Contact,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Snapshot> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.check_fence()?;
        if self.profiles.group().is_some() {
            return Err(Error::Denied);
        }
        if self.running.is_some() || self.invitation.is_some() {
            return Err(Error::State);
        }
        let mut next = self.profiles.peers().to_vec();
        next.retain(|c| !c.card.eq_ignore_ascii_case(&contact.card));
        next.push(contact);
        self.save_peers(next, persist)?;
        self.snapshot()
    }

    pub fn set_member(
        &mut self,
        id: Id,
        name: String,
        access: Access,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Snapshot> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.check_fence()?;
        if self.invitation.is_some() {
            return Err(Error::State);
        }
        if !self.profiles.group().is_some_and(|g| g.owner) {
            return Err(Error::Denied);
        }
        let mut next = self.profiles.peers().to_vec();
        let contact = next
            .iter_mut()
            .find(|c| contact_id(c) == Some(id))
            .ok_or(Error::Denied)?;
        contact.name = name.trim().to_string();
        contact.access = access;
        self.save_peers(next, persist)?;
        self.snapshot()
    }

    pub fn forget_peer(
        &mut self,
        id: Id,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Snapshot> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.check_fence()?;
        if self.invitation.is_some() {
            return Err(Error::State);
        }
        if self.profiles.group().is_some_and(|g| !g.owner) {
            return Err(Error::Denied);
        }
        let mut next = self.profiles.peers().to_vec();
        next.retain(|c| {
            c.via
                .as_deref()
                .or(c.meet.as_deref())
                .and_then(|s| Id::parse(s).ok())
                != Some(id)
                && contact_id(c) != Some(id)
        });
        if next.len() == self.profiles.peers().len() {
            return Err(Error::Configuration);
        }
        if self.profiles.group().is_none() {
            self.stop();
        }
        self.save_peers(next, persist)?;
        self.snapshot()
    }

    /// Create a new managed owner profile and immediately issue its first
    /// member enrollment code.
    pub fn create_managed_network(
        &mut self,
        name: String,
        meeting: String,
        default_access: Access,
        purpose: u8,
        policy: SelectorPolicy,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<(Snapshot, String)> {
        let offer = self.prepare_network(name, meeting, default_access, purpose, policy)?;
        let (offered, code) = offer.reserve()?;
        Ok((self.install_invite(offered, persist)?, code))
    }

    /// The first part of [`Self::create_managed_network`].
    pub(crate) fn prepare_network(
        &mut self,
        name: String,
        meeting: String,
        default_access: Access,
        purpose: u8,
        policy: SelectorPolicy,
    ) -> Result<Offer> {
        if self.config.policy != HostPolicy::Standard
            && (!matches!(self.config.policy, HostPolicy::Setup { .. })
                || !self.profiles.peers().is_empty()
                || default_access != Access::Packets
                || self.profiles.group().is_some())
        {
            return Err(Error::Denied);
        }
        self.check_fence()?;
        if self.running.is_some() || self.invitation.is_some() {
            return Err(Error::State);
        }
        self.profiles.retain_slots(&self.key)?;
        let mut profiles = self.profiles.clone();
        profiles.select(name, true)?;
        profiles.manage(true, meeting.clone());
        profiles.validate_with(&self.key, &self.config.mesh_config(false))?;
        let identity = profiles.handle(&self.key)?;
        let created = Some(profiles.current());
        self.offer(&meeting, default_access, purpose, policy, identity, created)
    }

    /// Issue a one-use member enrollment code on the active managed owner
    /// profile.
    pub fn issue_member_invite(
        &mut self,
        access: Access,
        purpose: u8,
        policy: SelectorPolicy,
    ) -> Result<(Snapshot, String)> {
        let offer = self.prepare_invite(access, purpose, policy)?;
        let (offered, code) = offer.reserve()?;
        Ok((self.install_invite(offered, |_| Ok(()))?, code))
    }

    /// The first part of [`Self::issue_member_invite`].
    pub(crate) fn prepare_invite(
        &mut self,
        access: Access,
        purpose: u8,
        policy: SelectorPolicy,
    ) -> Result<Offer> {
        if self.config.policy != HostPolicy::Standard
            && (!matches!(self.config.policy, HostPolicy::Setup { .. })
                || !self.profiles.peers().is_empty()
                || access != Access::Packets)
        {
            return Err(Error::Denied);
        }
        self.check_fence()?;
        if self.invitation.is_some() {
            return Err(Error::State);
        }
        let group = self.profiles.group().ok_or(Error::State)?;
        if !group.owner || self.profiles.peers().len() >= LIMIT {
            return Err(Error::Denied);
        }
        let meeting = group.meeting.clone();
        let identity = self.key_handle()?;
        self.offer(&meeting, access, purpose, policy, identity, None)
    }

    fn offer(
        &mut self,
        meeting: &str,
        access: Access,
        purpose: u8,
        policy: SelectorPolicy,
        identity: KeyHandle,
        created: Option<Profile>,
    ) -> Result<Offer> {
        Ok(Offer {
            endpoint: self.ensure_meeting(meeting)?,
            app_domain: self.config.app_domain,
            purpose,
            policy,
            identity,
            entry: self.config.entry(),
            access,
            created,
        })
    }

    /// The last part of [`Self::issue_member_invite`] and
    /// [`Self::create_managed_network`]. The host can have changed meanwhile.
    pub(crate) fn install_invite(
        &mut self,
        offered: Offered,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Snapshot> {
        self.check_fence()?;
        let result = self.accept_offer(offered, persist);
        if result.is_err() {
            self.maybe_release_station();
        }
        result?;
        self.snapshot()
    }

    fn accept_offer(
        &mut self,
        Offered { invite, created }: Offered,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<()> {
        if self.invitation.is_some() || created.is_some() && self.running.is_some() {
            return Err(Error::State);
        }
        if let Some(network) = created {
            let mut profiles = self.profiles.clone();
            profiles.adopt(network)?;
            profiles.validate_with(&self.key, &self.config.mesh_config(false))?;
            persist(&profiles)?;
            self.profiles = profiles;
        }
        let owner = self.profiles.group().is_some_and(|g| g.owner);
        if !owner || self.key_handle()?.contact() != invite.invitation.identity().contact() {
            return Err(Error::State);
        }
        self.invitation = Some(invite);
        Ok(())
    }

    /// Poll an active managed member enrollment invitation. Returns
    /// `(snapshot, completed)`. When `completed == true`, the peer has been
    /// persisted and confirmed with the final SPAKE2 proof.
    pub fn poll_member_invite(
        &mut self,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<(Snapshot, bool)> {
        let peer = self.complete_invite(|_, _| true, persist)?;
        Ok((self.snapshot()?, peer.is_some()))
    }

    pub(crate) fn complete_invite(
        &mut self,
        approve: impl FnOnce(&[u8; 32], Access) -> bool,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Option<Id>> {
        let Some((pair, access)) = self.poll_approval()? else {
            return Ok(None);
        };
        if !approve(&pair.peer, access) {
            return Err(Error::Denied);
        }
        self.commit_approval(pair, access, None, persist).map(Some)
    }
    pub(crate) fn poll_approval(&mut self) -> Result<Option<(crate::Pairing, Access)>> {
        self.check_fence()?;
        let active = self.invitation.take().ok_or(Error::CodeExpired)?;
        let Some(pair) = active.invitation.poll()? else {
            self.invitation = Some(active);
            return Ok(None);
        };
        if self.key_handle()?.contact() != active.invitation.identity().contact() {
            self.maybe_release_station();
            return Err(Error::State);
        }
        Ok(Some((pair, active.access)))
    }
    pub(crate) fn commit_approval(
        &mut self,
        mut pair: crate::Pairing,
        access: Access,
        replace: Option<Id>,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Id> {
        self.check_fence()?;
        if self.invitation.is_some() || !self.profiles.group().is_some_and(|g| g.owner) {
            return Err(Error::State);
        }
        let mut next = self.profiles.peers().to_vec();
        let mut fresh = default_contact(pair.peer, "Device", access);
        if let Some(old) = replace {
            if next.iter().any(|c| contact_id(c) == contact_id(&fresh)) {
                return Err(Error::Denied);
            }
            let existing = next
                .iter_mut()
                .find(|c| contact_id(c) == Some(old))
                .ok_or(Error::Denied)?;
            if existing.access != access {
                return Err(Error::Denied);
            }
            fresh.name.clone_from(&existing.name);
            *existing = fresh;
        } else if let Some(existing) = next.iter_mut().find(|c| c.card == fresh.card) {
            existing.access = access;
        } else {
            next.push(fresh);
        }
        self.save_peers(next, persist)?;
        if !self.fence.valid() {
            self.stop();
            return Err(Error::State);
        }
        pair.confirm()?;
        self.maybe_release_station();
        Ok(Id::of_public_key(&pair.peer))
    }

    pub fn cancel_invite(&mut self) {
        self.invitation = None;
        self.maybe_release_station();
    }

    /// Join an existing managed network using an 8-digit invitation code,
    /// creating and persisting a new member profile.
    pub fn join_managed_network(
        &mut self,
        meeting: String,
        code: String,
        purpose: u8,
        profile_name_prefix: &str,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Snapshot> {
        let joining = self.prepare_join(meeting, code, purpose, profile_name_prefix)?;
        self.install_join(joining.claim()?, persist)
    }

    /// The first part of [`Self::join_managed_network`].
    pub(crate) fn prepare_join(
        &mut self,
        meeting: String,
        code: String,
        purpose: u8,
        profile_name_prefix: &str,
    ) -> Result<Joining> {
        let code = Zeroizing::new(code);
        if self.config.policy != HostPolicy::Standard
            && (!matches!(self.config.policy, HostPolicy::Setup { .. })
                || !self.profiles.peers().is_empty()
                || self.profiles.group().is_some())
        {
            return Err(Error::Denied);
        }
        self.check_fence()?;
        if self.running.is_some() || self.invitation.is_some() {
            return Err(Error::State);
        }
        self.config.validate_meeting(&meeting)?;
        let mut profiles = self.profiles.clone();
        self.profiles.retain_slots(&self.key)?;
        let prefix = if profile_name_prefix.trim().is_empty() {
            "Shared network"
        } else {
            profile_name_prefix.trim()
        };
        let name = (1..=8)
            .map(|n| {
                if n == 1 {
                    prefix.to_string()
                } else {
                    format!("{prefix} {n}")
                }
            })
            .find(|candidate| {
                !profiles
                    .names()
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(candidate))
            })
            .ok_or(Error::Capacity)?;
        profiles.select(name, true)?;
        Ok(Joining {
            meeting,
            app_domain: self.config.app_domain,
            code,
            purpose,
            public_key: profiles.handle(&self.key)?.public_key(),
            network: Network(self.config.network.clone()),
            access: match self.config.policy {
                HostPolicy::Standard => Access::Services,
                _ => Access::Packets,
            },
            profile: profiles.current(),
        })
    }

    /// The last part of [`Self::join_managed_network`]. The host can have changed
    /// meanwhile.
    pub(crate) fn install_join(
        &mut self,
        joined: Profile,
        persist: impl FnOnce(&Profiles) -> Result<()>,
    ) -> Result<Snapshot> {
        self.check_fence()?;
        if self.running.is_some() || self.invitation.is_some() {
            return Err(Error::State);
        }
        let mut profiles = self.profiles.clone();
        profiles.adopt(joined)?;
        profiles.validate_with(&self.key, &self.config.mesh_config(false))?;
        persist(&profiles)?;
        self.profiles = profiles;
        self.station = None;
        self.snapshot()
    }

    pub fn nearby(&self, peer: Id, address: Option<SocketAddr>) -> Result<()> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .nearby(peer, address)
    }

    pub fn inject(&self, layer: Layer, bytes: &[u8]) -> Result<()> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .send(layer, bytes)
    }

    pub fn read(&self) -> Result<Option<(Layer, Vec<u8>)>> {
        self.running.as_ref().ok_or(Error::State)?.receive()
    }

    /// Forward authenticated IP packets to a single nonblocking sink on the
    /// worker thread. The sink must never re-enter this host.
    pub fn attach_ip(&self, sink: impl Fn(&[u8]) -> bool + Send + 'static) -> Result<()> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .attach(Box::new(sink))
    }

    pub fn path_revision(&self, peer: Id) -> Result<u64> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .path_revision(peer)
    }

    pub fn grant_app_scope(&self, peer: Id, scope: AppScope) -> Result<()> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .grant_app_scope(peer, scope)
    }

    pub fn revoke_app_scope(&self, peer: Id, scope: AppScope) -> Result<()> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .revoke_app_scope(peer, scope)
    }

    pub fn open_channel(&self, peer: Id, scope: AppScope) -> Result<ChannelHandle> {
        self.open_route(peer, scope, None)
    }

    pub(crate) fn open_route(
        &self,
        peer: Id,
        scope: AppScope,
        route: Option<(crate::channel::routed::Route, usize)>,
    ) -> Result<ChannelHandle> {
        let local_id = self.key_handle()?.id;
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .open_channel(local_id, peer, scope, route)
    }

    pub(crate) fn listen(
        &self,
        scope: AppScope,
        route: crate::channel::routed::Route,
        allowed: Allowed,
    ) -> Result<Doorbell> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .listen(scope, route, allowed)
    }

    pub(crate) fn service_card(&self, id: Id) -> Result<String> {
        self.running
            .as_ref()
            .ok_or(Error::NoRoute)?
            .service_card(id)
    }

    pub(crate) fn known(&self, allowed: &Allowed) -> Result<Vec<Id>> {
        self.running.as_ref().ok_or(Error::State)?.known(allowed)
    }

    pub fn open_channel_inbox(
        &self,
        peer: Id,
        scope: AppScope,
    ) -> Result<(u64, mpsc::Receiver<ChannelInbound>)> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .open_channel_inbox(peer, scope)
    }

    pub fn send_channel_frame(
        &self,
        peer: Id,
        scope: AppScope,
        frame: &[u8],
        expected_revision: u64,
    ) -> Result<()> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .send_channel_frame(peer, scope, frame, expected_revision)
    }

    pub fn close_channel_inbox(&self, peer: Id, scope: AppScope) {
        if let Some(worker) = self.running.as_ref() {
            worker.close_channel_inbox(peer, scope);
        }
    }

    /// Share a loopback UDP `LNS1` service target exclusively with one peer
    /// (`psk-gateway` feature).
    #[cfg(feature = "psk-gateway")]
    pub fn share_service_udp(&self, target: Option<(Id, u16)>) -> Result<()> {
        if self.config.policy != HostPolicy::Standard || self.config.network.is_some() {
            return Err(Error::Denied);
        }
        self.running.as_ref().ok_or(Error::State)?.share_udp(target)
    }

    /// Attach a cross-platform in-process `LNS1` service channel exclusively
    /// for one peer (`psk-gateway` feature). When running in managed mode and
    /// `grant` is `Some`, advertises the 16-byte ephemeral grant in heartbeats
    /// to that peer.
    #[cfg(feature = "psk-gateway")]
    pub fn attach_local_service(
        &self,
        peer: Id,
        grant: Option<[u8; 16]>,
    ) -> Result<LocalServiceEndpoint> {
        let (transport, endpoint) = in_process_service_channel(64);
        self.attach_service_transport(peer, grant, transport)?;
        Ok(endpoint)
    }

    #[cfg(feature = "psk-gateway")]
    pub fn attach_service_transport(
        &self,
        peer: Id,
        grant: Option<[u8; 16]>,
        transport: Box<dyn ServiceTransport>,
    ) -> Result<()> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .attach_service_transport(peer, grant, transport)
    }

    #[cfg(feature = "psk-gateway")]
    pub fn detach_shared_service(&self) -> Result<()> {
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .detach_shared_service()
    }

    #[cfg(feature = "psk-gateway")]
    pub fn set_fleet_service_grant(&self, grant: Option<[u8; 16]>) -> Result<()> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .set_fleet_service_grant(grant)
    }

    #[cfg(feature = "psk-gateway")]
    pub fn peer_service_grant(&self, peer: Id) -> Result<Zeroizing<[u8; 16]>> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .peer_service_grant(peer)
    }

    #[cfg(feature = "psk-gateway")]
    pub fn exchange_psk(
        &self,
        peer: Id,
        key: &psk_rpc::Key,
        body: &[u8],
        expected_revision: u64,
    ) -> Result<Vec<u8>> {
        if self.config.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        self.running
            .as_ref()
            .ok_or(Error::State)?
            .exchange_psk(peer, key, body, expected_revision)
    }
}

/// Execute one direct UDP `LNS1` PSK RPC exchange against `address`
/// (`psk-gateway` feature).
#[cfg(feature = "psk-gateway")]
pub fn direct_psk_exchange(
    address: SocketAddr,
    key: &psk_rpc::Key,
    body: &[u8],
    max_body: usize,
) -> Result<Vec<u8>> {
    use std::net::UdpSocket;
    use std::time::Duration;

    leynet_core::mesh::validate_endpoint(address)?;
    let socket = UdpSocket::bind(if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(address)?;
    psk_rpc::exchange(key, body, max_body, |packet| {
        let expected = psk_rpc::ExpectedReply::for_request(packet)?;
        let deadline = Instant::now() + Duration::from_secs(7);
        socket.send(packet)?;
        let mut buffer = [0u8; psk_rpc::MAX + 1];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Unavailable);
            }
            socket.set_read_timeout(Some(remaining))?;
            let n = match socket.recv(&mut buffer) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(Error::Unavailable),
            };
            if expected.matches(&buffer[..n]) {
                return Ok(buffer[..n].to_vec());
            }
        }
    })
}

fn default_contact(peer: [u8; 32], prefix: &str, access: Access) -> Contact {
    let card = format_contact_card(&peer);
    let suffix = hex::encode(&Sha256::digest(peer)[6..8]);
    Contact {
        name: format!("{prefix} {suffix}"),
        card,
        endpoint: None,
        access,
        via: None,
        meet: None,
        automatic: false,
    }
}

/// The STUN server to use with this meeting point.
fn reflector(configured: Option<&str>, meeting: &str) -> Option<String> {
    match configured {
        Some("") => None,
        Some(server) => Some(server.to_owned()),
        // A meeting point with an address serves one local network.
        None if meeting.parse::<SocketAddr>().is_ok() => None,
        None => Some(format!("{meeting}:{}", leynet_core::stun::DEFAULT_PORT)),
    }
}

fn validate_stun_endpoint(s: &str) -> Result<()> {
    let (name, port) = s.rsplit_once(':').ok_or(Error::Configuration)?;
    if name.is_empty()
        || name.len() > 253
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.'))
        || port.parse::<u16>().unwrap_or_default() == 0
    {
        return Err(Error::Configuration);
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn devices_ask_their_own_meeting_point_unless_told_otherwise() {
    let host = "meet.example.com";
    assert_eq!(
        reflector(None, host).as_deref(),
        Some("meet.example.com:3478")
    );
    assert_eq!(reflector(None, "192.168.1.9:48774"), None);
    assert_eq!(reflector(Some(""), host), None);
    assert_eq!(reflector(Some("a.b:1"), host).as_deref(), Some("a.b:1"));
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Host>();
};

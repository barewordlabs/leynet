//! Serverless bilateral mesh engine (`LNM1`).
//!
//! A contact contains only a public key (`lyn1-...`). Both endpoints must
//! independently authorize that exact key. Relay routes are explicit, one hop,
//! and carry the original end-to-end encrypted `LNM1` record.

mod frame;
mod introduction;
mod link;
mod members;
mod paths;
#[cfg(test)]
mod tests;

use crate::Instant;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use frame::{Layer, MTU};
pub use link::MAGIC;
use link::{Event, Link, Packet};
use members::{DIRECTORY, Directory};
pub use members::{DirectoryState, Interests};
use paths::PATHS;

use crate::config::MeshConfig;
use crate::identity::{Id, KeyHandle, card_id, parse_contact_card, validate_contributory_peer_key};
use crate::{Error, Result};

/// Distinct virtual IPv4 slots in the address plan, less the local identity.
/// Real rosters must also pass collision and deployment budget checks.
pub const LIMIT: usize = 256 * 254 - 1;
/// Maximum `LNM1` datagram size in bytes.
pub const DATAGRAM: usize = link::MAX;
/// Maximum service request/response payload size carried in tags `5`/`6`.
pub const MAX_SERVICE_DATAGRAM: usize = 1200;

const PROBE: u8 = 17;
const SAMPLE: u8 = 18;
const BYE: u8 = 19;
/// Time for a direct path to prove itself after the peer's relay leg closed.
const PROOF: Duration = Duration::from_secs(1);
const MEET: u8 = 7;
const ENDPOINT: u8 = 8;
const RELAY: u8 = 3;
const FORWARD: u8 = 4;
const IP: u8 = 1;
const ETHERNET: u8 = 2;
const REQUEST: u8 = 5;
const RESPONSE: u8 = 6;
const CHANNEL: u8 = 11;
/// Peers that may hold a direct meeting room each while the owner is away.
pub const ROOM_LIMIT: usize = 64;

/// Channel data selection. Control traffic always follows the managed mesh.
#[cfg(feature = "channel")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChannelRoute {
    Automatic,
    Primary,
    Carrier,
}

/// Verify outer `LNM1` framing without decrypting or authenticating payload.
pub fn framed(bytes: &[u8]) -> bool {
    Packet::parse(bytes).is_ok_and(|p| p.from != p.to)
}

/// Logical address for managed carriers. Never send this address to an OS socket.
pub fn carrier_address(peer: Id) -> SocketAddr {
    let mut ip = [0; 16];
    ip[..4].copy_from_slice(b"\xfdlyn");
    ip[8..].copy_from_slice(peer.as_bytes());
    SocketAddr::from((ip, 0))
}

/// Extract destination peer [`Id`] from an `LNM1` outer header.
pub fn packet_destination(bytes: &[u8]) -> Result<Id> {
    Ok(Packet::parse(bytes)?.to)
}

/// Check whether an `LNM1` outer header is addressed from `from` to `to`.
pub fn packet_addressed_to(from: Id, to: Id, bytes: &[u8]) -> bool {
    Packet::parse(bytes).is_ok_and(|p| p.from == from && p.to == to)
}

pub fn validate_endpoint(addr: SocketAddr) -> Result<()> {
    let ip = addr.ip().to_canonical();
    if addr.port() == 0
        || ip.is_multicast()
        || ip.is_unspecified()
        || matches!(ip, IpAddr::V4(a) if a.is_broadcast() || a.octets()[0] == 0)
    {
        return Err(Error::Configuration);
    }
    Ok(())
}

/// Base peer access mode enforced independently by both sides on ingress and
/// egress. Never implies [`crate::channel::AppScope`] authorization.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Access {
    #[default]
    Full,
    Services,
    Packets,
}

impl Access {
    pub const fn service(self) -> bool {
        !matches!(self, Self::Packets)
    }

    pub const fn packets(self) -> bool {
        !matches!(self, Self::Services)
    }
}

/// Pinned peer contact definition.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]
pub struct Contact {
    pub name: String,
    pub card: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub access: Access,
    #[cfg_attr(feature = "serde", serde(default))]
    pub automatic: bool,
    pub endpoint: Option<SocketAddr>,
    pub via: Option<String>,
    pub meet: Option<String>,
}

/// Compute the 8-byte peer [`Id`] for a [`Contact`].
pub fn contact_id(contact: &Contact) -> Option<Id> {
    card_id(&contact.card)
}

struct Peer {
    key: [u8; 32],
    // Derived on first use. A slot-backed identity answers one agreement.
    gate: std::sync::OnceLock<Zeroizing<[u8; 32]>>,
    id: Id,
    via: Option<Id>,
    meet: Option<Id>,
    contact: Contact,
}

impl Peer {
    fn gate(&self, identity: &KeyHandle) -> Result<&[u8; 32]> {
        if self.gate.get().is_none() {
            let _ = self.gate.set(identity.hello_key(&self.key)?);
        }
        self.gate.get().map(|key| &**key).ok_or(Error::State)
    }

    fn parse(contact: Contact) -> Result<Self> {
        if contact.name.trim().is_empty()
            || contact.name.len() > 64
            || contact.name.chars().any(char::is_control)
        {
            return Err(Error::Configuration);
        }
        let key = parse_contact_card(&contact.card)?;
        // Reject low-order points without accessing an external key slot.
        validate_contributory_peer_key(&[0x42; 32], &key)?;
        let id = Id::of_public_key(&key);
        if let Some(endpoint) = contact.endpoint {
            validate_endpoint(endpoint)?;
        }
        let via = contact.via.as_deref().map(Id::parse).transpose()?;
        let meet = contact.meet.as_deref().map(Id::parse).transpose()?;
        if contact.automatic && via.is_none() {
            return Err(Error::Configuration);
        }
        if [meet.is_some(), via.is_some(), contact.endpoint.is_some()]
            .into_iter()
            .filter(|v| *v)
            .count()
            > 1
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            id,
            key,
            gate: Default::default(),
            via,
            meet,
            contact,
        })
    }
}

struct Entry {
    dormant: bool,
    peer: Peer,
    link: Link,
    shortcut: Option<Box<Link>>,
    learned: Option<(SocketAddr, Instant)>,
    candidate: Option<(SocketAddr, Instant)>,
    candidate_ipv6: Option<(SocketAddr, Instant)>,
    nearby: Option<SocketAddr>,
    asked: Option<Instant>,
    remote_epoch: Option<[u8; 8]>,
    // Session and sequence of the last accepted address hints.
    hinted: Option<([u8; 8], u64)>,
    path_revision: u64,
    // Last time a managed owner saw this member online.
    present: Option<Instant>,
    // The relay leg closed. The peer may be gone, so the direct path must
    // answer this token.
    suspect: Option<(Instant, [u8; 16])>,
}

impl Entry {
    fn new(peer: Peer) -> Self {
        Entry {
            dormant: false,
            shortcut: peer.contact.automatic.then(Box::default),
            peer,
            link: Link::default(),
            learned: None,
            candidate: None,
            candidate_ipv6: None,
            nearby: None,
            asked: None,
            remote_epoch: None,
            hinted: None,
            path_revision: 0,
            present: None,
            suspect: None,
        }
    }

    fn renew_shortcut(&mut self) {
        match &mut self.shortcut {
            Some(link) => link.reset(),
            empty => *empty = Some(Box::new(Link::managed_path())),
        }
    }

    fn use_direct(&self, now: Instant) -> bool {
        self.learned.is_some() && self.shortcut.as_ref().is_some_and(|link| link.live(now))
    }

    fn selected(&self, now: Instant) -> &Link {
        match &self.shortcut {
            Some(link) if self.use_direct(now) => link,
            _ => &self.link,
        }
    }

    fn helper(&self) -> Option<Id> {
        if self.shortcut.is_some() {
            self.peer.via
        } else {
            self.peer.meet
        }
    }

    fn gateway(&self, now: Instant) -> bool {
        self.peer.contact.access.service() && self.selected(now).gateway(now)
    }

    fn direct(&self) -> Option<SocketAddr> {
        self.learned.map(|(a, _)| a).or(self.peer.contact.endpoint)
    }

    fn confirmed(&mut self, address: SocketAddr, now: Instant) {
        self.learned = Some((address, now));
        self.candidate = None;
        self.candidate_ipv6 = None;
        self.asked = None;
    }
}

/// Coarse local progress for a still-relayed managed link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum DirectCheck {
    WaitingForPeer,
    NoMatch,
    Local,
    Internet,
}

/// Progress on the selected authenticated path. Application permissions
/// remain independent of path readiness.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(rename_all = "snake_case")
)]
pub enum PeerState {
    #[default]
    Connecting,
    /// The peer authenticated but shares no required protocol revision.
    Incompatible,
    AwaitingDirectory,
    Online,
}

/// Non-secret status view of one peer in a [`Mesh`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Status {
    pub id: String,
    pub name: String,
    pub address: String,
    pub ipv6: String,
    pub mac: String,
    pub endpoint: Option<SocketAddr>,
    pub via: Option<String>,
    pub meet: Option<String>,
    pub online: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub state: PeerState,
    pub gateway: bool,
    pub path_revision: u64,
    pub service_grant: bool,
    pub automatic: bool,
    pub relayed: bool,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub direct_check: Option<DirectCheck>,
    pub access: Access,
    pub latency_ms: Option<u64>,
    /// Revisions selected on the active authenticated inbound session.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub negotiated: Option<crate::compat::Selection>,
}

/// Outbound encrypted `LNM1` datagram destined for a socket or switch marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram(pub SocketAddr, pub Vec<u8>);

/// Inbound event produced by [`Mesh::receive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    PathSample {
        peer: Id,
        token: [u8; 16],
    },
    Send(Datagram),
    Introduce(Datagram, Datagram),
    Frame(Layer, Vec<u8>),
    Service {
        from: Id,
        reply: bool,
        body: Vec<u8>,
    },
    #[cfg(feature = "channel")]
    Channel {
        from: Id,
        scope: crate::channel::AppScope,
        path_revision: u64,
        body: Vec<u8>,
    },
    None,
}

/// Immutable authority for a managed pair. A scope is an upper bound,
/// and still requires an explicit grant.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostPolicy {
    #[default]
    Standard,
    #[cfg(feature = "channel")]
    Setup {
        scope: crate::channel::AppScope,
    },
    #[cfg(feature = "channel")]
    Verifying {
        peer: [u8; 32],
        direct_only: bool,
        scope: crate::channel::AppScope,
    },
    Packets {
        peer: [u8; 32],
        direct_only: bool,
    },
}

impl HostPolicy {
    pub fn permits_ip(self, direct: bool) -> bool {
        match self {
            Self::Standard => true,
            #[cfg(feature = "channel")]
            Self::Setup { .. } => false,
            #[cfg(feature = "channel")]
            Self::Verifying { direct_only, .. } => direct || !direct_only,
            Self::Packets { direct_only, .. } => direct || !direct_only,
        }
    }

    #[cfg(feature = "channel")]
    pub fn permits_scope(self, requested: crate::channel::AppScope) -> bool {
        match self {
            Self::Standard => true,
            Self::Setup { scope } | Self::Verifying { scope, .. } => requested == scope,
            Self::Packets { .. } => false,
        }
    }
}

/// Pure sans-I/O LeyNet v1 peer mesh state machine.
pub struct Mesh {
    interests: Option<std::sync::Arc<Interests>>,
    on_demand: bool,
    config: MeshConfig,
    policy: HostPolicy,
    directory: Directory,
    pending_roster: Option<members::Assembly>,
    // Last directory generation this owner published.
    published: u64,
    // Owner sessions that delivered a directory, over the relay and direct.
    owner_sessions: [Option<[u8; 8]>; 2],
    publication: members::Publication,
    // Entries learned later never reuse a revision an earlier admission had.
    admissions: u64,
    identity: KeyHandle,
    peers: BTreeMap<Id, Box<Entry>>,
    gateway: bool,
    shared: Option<Id>,
    service_grant: Option<Zeroizing<[u8; 16]>>,
    fleet_service_grant: Option<Zeroizing<[u8; 16]>>,
    hints: [u8; 12],
    hint_ipv6: [u8; 18],
    path_epoch: [u8; 8],
    next_hints: Option<Instant>,
    pub forwarded: u64,
    requests: BTreeMap<(Id, Id), Instant>,
    relay_requests: BTreeMap<(Id, Id), Instant>,
    #[cfg(feature = "channel")]
    app_scopes: BTreeMap<Id, std::collections::BTreeSet<crate::channel::AppScope>>,
    #[cfg(feature = "channel")]
    listening: std::collections::BTreeSet<crate::channel::AppScope>,
}

impl Mesh {
    pub fn new(
        identity: impl Into<KeyHandle>,
        contacts: Vec<Contact>,
        config: MeshConfig,
    ) -> Result<Self> {
        let identity = identity.into();
        if identity.id != Id::of_public_key(&identity.public_key()) {
            return Err(Error::Configuration);
        }
        config.validate()?;
        if contacts.len() > LIMIT {
            return Err(Error::Capacity);
        }
        let plan = &config.address_plan;
        let mut peers = BTreeMap::<Id, Box<Entry>>::new();
        let mut ips = std::collections::BTreeSet::from([plan.ipv4_of(identity.id)]);
        let mut macs = std::collections::BTreeSet::from([plan.mac_of(identity.id)]);
        for contact in contacts {
            let peer = Peer::parse(contact)?;
            if !ips.insert(plan.ipv4_of(peer.id)) || !macs.insert(plan.mac_of(peer.id)) {
                return Err(Error::Configuration);
            }
            peers.insert(peer.id, Box::new(Entry::new(peer)));
        }
        for entry in peers.values() {
            if let Some(via) = entry.peer.via.or(entry.peer.meet)
                && peers
                    .get(&via)
                    .is_none_or(|r| r.peer.via.is_some() || r.peer.meet.is_some())
            {
                return Err(Error::Configuration);
            }
        }
        Ok(Self {
            config,
            identity,
            interests: None,
            on_demand: false,
            policy: HostPolicy::Standard,
            directory: Directory::None,
            pending_roster: None,
            published: 0,
            owner_sessions: [None; 2],
            publication: members::Publication::default(),
            admissions: 0,
            peers,
            gateway: false,
            shared: None,
            service_grant: None,
            fleet_service_grant: None,
            hints: [0; 12],
            hint_ipv6: [0; 18],
            path_epoch: [0; 8],
            next_hints: None,
            forwarded: 0,
            requests: BTreeMap::new(),
            relay_requests: BTreeMap::new(),
            #[cfg(feature = "channel")]
            app_scopes: BTreeMap::new(),
            #[cfg(feature = "channel")]
            listening: Default::default(),
        })
    }

    /// Constrain a freshly configured managed node to one existing packet
    /// contact. Reconfiguration and delegated roster expansion are forbidden.
    pub fn restrict_pair(&mut self, policy: HostPolicy) -> Result<()> {
        if self.policy != HostPolicy::Standard || !self.is_managed() || self.peers.len() != 1 {
            return Err(Error::Denied);
        }
        let entry = self.peers.values().next().ok_or(Error::Denied)?;
        let pinned = match policy {
            HostPolicy::Standard => return Err(Error::Denied),
            #[cfg(feature = "channel")]
            HostPolicy::Setup { .. } => entry.peer.key,
            #[cfg(feature = "channel")]
            HostPolicy::Verifying { peer, .. } => peer,
            HostPolicy::Packets { peer, .. } => peer,
        };
        if entry.peer.key != pinned || entry.peer.contact.access != Access::Packets {
            return Err(Error::Denied);
        }
        #[cfg(feature = "channel")]
        self.app_scopes.clear();
        #[cfg(feature = "channel")]
        self.listening.clear();
        self.config.relay = false;
        self.policy = policy;
        Ok(())
    }

    /// True only while the pinned pair has a live, authorized UDP shortcut.
    pub fn pair_direct_ready(&self, now: Instant) -> bool {
        self.policy != HostPolicy::Standard
            && self.policy.permits_ip(true)
            && self.directory.authorized(now)
            && self
                .peers
                .values()
                .next()
                .is_some_and(|p| p.use_direct(now) && p.selected(now).permits(IP, now))
    }

    pub const fn id(&self) -> Id {
        self.identity.id
    }

    pub const fn config(&self) -> &MeshConfig {
        &self.config
    }

    pub fn set_local_discovery(&mut self, enabled: bool) {
        self.config.local_discovery = enabled;
    }

    pub const fn local_discovery(&self) -> bool {
        self.config.local_discovery
    }

    /// Defer new directory-learned sessions until either endpoint requests one.
    /// Existing sessions are unaffected. Disabling wakes all dormant entries.
    pub fn set_on_demand(&mut self, enabled: bool) {
        self.on_demand = enabled;
        if !enabled {
            for entry in self.peers.values_mut() {
                entry.dormant = false;
            }
        }
    }
    /// Request an authenticated session on the next tick. Never adds a grant.
    pub fn request_peer(&mut self, id: Id) -> Result<()> {
        let entry = self.peers.get_mut(&id).ok_or(Error::NoRoute)?;
        entry.dormant = false;
        Ok(())
    }
    pub fn is_managed(&self) -> bool {
        !matches!(self.directory, Directory::None)
    }

    pub fn is_authorized(&self, now: Instant) -> bool {
        self.directory.authorized(now)
    }

    /// Supply a transient platform-discovered LAN address for an addressless
    /// contact when `local_discovery` is enabled. Never persisted.
    pub fn set_nearby(&mut self, id: Id, address: Option<SocketAddr>) -> Result<()> {
        let entry = self.peers.get_mut(&id).ok_or(Error::Denied)?;
        if !self.config.local_discovery
            || entry.peer.contact.endpoint.is_some()
            || entry.peer.via.is_some()
            || entry.peer.meet.is_some()
        {
            return Err(Error::Denied);
        }
        if let Some(addr) = address {
            validate_endpoint(addr)?;
            let SocketAddr::V4(v4) = addr else {
                return Err(Error::Configuration);
            };
            let ip = *v4.ip();
            if !(ip.is_private() || ip.is_link_local())
                || self.config.address_plan.is_excluded_ipv4(ip)
                || ip.octets()[3] == 255
            {
                return Err(Error::Configuration);
            }
        }
        entry.nearby = address;
        Ok(())
    }

    /// Advertise or withdraw local service gateway availability on all links.
    pub fn set_gateway(&mut self, enabled: bool) {
        self.gateway = enabled;
        for entry in self.peers.values_mut() {
            entry.link.announce();
            if let Some(link) = &mut entry.shortcut {
                link.announce();
            }
        }
    }

    /// Share local service gateway availability exclusively with one selected peer.
    pub fn share_service_with(
        &mut self,
        id: Option<Id>,
        grant: Option<Zeroizing<[u8; 16]>>,
    ) -> Result<()> {
        if self.gateway
            || id.is_some_and(|who| {
                !self
                    .peers
                    .get(&who)
                    .is_some_and(|p| p.peer.contact.access.service())
            })
        {
            return Err(Error::Denied);
        }
        for peer in [self.shared, id].into_iter().flatten() {
            if let Some(entry) = self.peers.get_mut(&peer) {
                entry.link.announce();
                if let Some(link) = &mut entry.shortcut {
                    link.announce();
                }
            }
        }
        self.shared = id;
        self.service_grant = if id.is_some() { grant } else { None };
        Ok(())
    }

    /// Advertise an ephemeral 16-byte service grant to all authorized
    /// `Full`/`Services` peers on a managed network (or `None` to withdraw).
    pub fn set_fleet_service_grant(&mut self, key: Option<Zeroizing<[u8; 16]>>) {
        self.fleet_service_grant = key;
        for entry in self.peers.values_mut() {
            entry.link.announce();
            if let Some(link) = &mut entry.shortcut {
                link.announce();
            }
        }
    }

    /// Current monotonic `path_revision` of `id`. An explicit relay route
    /// follows its first hop. A managed member keeps its own revision, so an
    /// owner restart does not reset channels between other members.
    pub fn peer_path_revision(&self, id: Id) -> Option<u64> {
        let entry = self.peers.get(&id)?;
        match entry.peer.via {
            Some(first) if !self.is_managed() => Some(self.peers.get(&first)?.path_revision),
            _ => Some(entry.path_revision),
        }
    }

    pub fn can_reach_service(&self, id: Id, now: Instant) -> bool {
        self.directory.authorized(now)
            && self
                .peers
                .get(&id)
                .is_some_and(|peer| peer.gateway(now) && peer.selected(now).permits(REQUEST, now))
    }

    /// Return the ephemeral 16-byte service grant currently advertised by `id`
    /// on a managed network.
    pub fn peer_service_grant(&self, id: Id, now: Instant) -> Result<Zeroizing<[u8; 16]>> {
        if !self.is_managed() || !self.directory.authorized(now) {
            return Err(Error::Denied);
        }
        self.peers
            .get(&id)
            .filter(|p| p.gateway(now) && p.selected(now).permits(REQUEST, now))
            .and_then(|p| p.selected(now).service_grant(now))
            .cloned()
            .ok_or(Error::ServiceUnavailable)
    }

    /// Seal an outgoing service request (Tag `5`) to `to`.
    pub fn seal_service_request(&mut self, to: Id, data: &[u8], now: Instant) -> Result<Datagram> {
        self.seal_service(to, false, data, now)
    }

    /// Seal an outgoing service reply (Tag `6`) to `to`.
    pub fn seal_service_reply(&mut self, to: Id, data: &[u8], now: Instant) -> Result<Datagram> {
        self.seal_service(to, true, data, now)
    }

    fn seal_service(&mut self, to: Id, reply: bool, data: &[u8], now: Instant) -> Result<Datagram> {
        if data.len() > MAX_SERVICE_DATAGRAM
            || !self.directory.authorized(now)
            || !self
                .peers
                .get(&to)
                .is_some_and(|peer| peer.peer.contact.access.service())
        {
            return Err(Error::Denied);
        }
        self.envelope(to, if reply { RESPONSE } else { REQUEST }, data, now)
    }

    #[cfg(feature = "channel")]
    pub fn grant_app_scope(&mut self, peer: Id, scope: crate::channel::AppScope) -> Result<()> {
        if !self.policy.permits_scope(scope) || !self.peers.contains_key(&peer) {
            return Err(Error::Denied);
        }
        self.app_scopes.entry(peer).or_default().insert(scope);
        Ok(())
    }

    /// Dynamically pin a Noise-authenticated peer contact card (`lyn1-...`) with
    /// `Access::Packets` (never granting `Access::Services`) and authorize `scope`.
    #[cfg(feature = "channel")]
    pub fn add_channel_peer(
        &mut self,
        name: String,
        card: &str,
        scope: crate::channel::AppScope,
    ) -> Result<Id> {
        if self.policy != HostPolicy::Standard {
            return Err(Error::Denied);
        }
        let peer = Peer::parse(Contact {
            name,
            card: card.trim().to_string(),
            access: Access::Packets,
            automatic: false,
            endpoint: None,
            via: None,
            meet: None,
        })?;
        let id = peer.id;
        let plan = &self.config.address_plan;
        if !self.peers.contains_key(&id) {
            if self.peers.len() >= LIMIT {
                return Err(Error::Capacity);
            }
            if self
                .peers
                .keys()
                .chain([&self.identity.id])
                .any(|existing| {
                    plan.ipv4_of(*existing) == plan.ipv4_of(id)
                        || plan.mac_of(*existing) == plan.mac_of(id)
                })
            {
                return Err(Error::Configuration);
            }
            self.admissions = self.admissions.saturating_add(1);
            let mut entry = Entry::new(peer);
            entry.path_revision = self.admissions;
            self.peers.insert(id, Box::new(entry));
        }
        self.app_scopes.entry(id).or_default().insert(scope);
        Ok(id)
    }

    /// Add or update a standalone contact on an unmanaged mesh in place without
    /// disrupting live sessions for other peers.
    ///
    /// Preserves strict per-peer `path_revision` monotonicity across updates and
    /// across remove-then-readd cycles.
    pub fn upsert_contact(&mut self, contact: Contact) -> Result<Id> {
        if self.policy != HostPolicy::Standard || self.is_managed() {
            return Err(Error::Denied);
        }
        let peer = Peer::parse(contact)?;
        let id = peer.id;
        if id == self.identity.id {
            return Err(Error::Configuration);
        }
        if let Some(via) = peer.via.or(peer.meet)
            && self
                .peers
                .get(&via)
                .is_none_or(|r| r.peer.via.is_some() || r.peer.meet.is_some())
        {
            return Err(Error::Configuration);
        }
        if self.peers.contains_key(&id) {
            if (peer.via.is_some() || peer.meet.is_some())
                && self
                    .peers
                    .values()
                    .any(|e| e.peer.id != id && (e.peer.via == Some(id) || e.peer.meet == Some(id)))
            {
                return Err(Error::Configuration);
            }
            let Some(existing) = self.peers.get_mut(&id) else {
                return Err(Error::State);
            };
            if existing.peer.contact == peer.contact {
                return Ok(id);
            }
            let same_transport = existing.peer.contact.access == peer.contact.access
                && existing.peer.contact.automatic == peer.contact.automatic
                && existing.peer.contact.endpoint == peer.contact.endpoint
                && existing.peer.contact.via == peer.contact.via
                && existing.peer.contact.meet == peer.contact.meet;
            if same_transport {
                existing.peer.contact.name = peer.contact.name;
                return Ok(id);
            }
            let next_rev = existing
                .path_revision
                .max(self.admissions)
                .saturating_add(1);
            self.admissions = next_rev;
            let service_ok = peer.contact.access.service();
            existing.link.reset();
            let mut replacement = Entry::new(peer);
            replacement.link = std::mem::take(&mut existing.link);
            if let (Some(new_sc), Some(old_sc)) =
                (&mut replacement.shortcut, &mut existing.shortcut)
            {
                old_sc.reset();
                **new_sc = std::mem::take(old_sc);
            }
            replacement.path_revision = next_rev;
            **existing = replacement;
            self.requests.retain(|&(a, b), _| a != id && b != id);
            self.relay_requests.retain(|&(a, b), _| a != id && b != id);
            if self.shared == Some(id) && !service_ok {
                self.shared = None;
                self.service_grant = None;
            }
            return Ok(id);
        }

        if self.peers.len() >= LIMIT {
            return Err(Error::Capacity);
        }
        let plan = &self.config.address_plan;
        if self
            .peers
            .keys()
            .chain([&self.identity.id])
            .any(|existing| {
                plan.ipv4_of(*existing) == plan.ipv4_of(id)
                    || plan.mac_of(*existing) == plan.mac_of(id)
            })
        {
            return Err(Error::Configuration);
        }
        self.admissions = self.admissions.saturating_add(1);
        let mut entry = Entry::new(peer);
        entry.path_revision = self.admissions;
        self.peers.insert(id, Box::new(entry));
        Ok(id)
    }

    /// Remove a contact from an unmanaged mesh in place without disrupting live
    /// sessions for other peers. Advances the monotonic admission epoch so a
    /// removed peer cannot reuse an older `path_revision` if re-added later.
    pub fn remove_contact(&mut self, id: Id) -> Result<bool> {
        if self.policy != HostPolicy::Standard || self.is_managed() {
            return Err(Error::Denied);
        }
        if !self.peers.contains_key(&id) {
            return Ok(false);
        }
        if self
            .peers
            .values()
            .any(|e| e.peer.id != id && (e.peer.via == Some(id) || e.peer.meet == Some(id)))
        {
            return Err(Error::Configuration);
        }
        let removed = self.peers.remove(&id);
        let prior_rev = removed.as_ref().map_or(0, |e| e.path_revision);
        self.admissions = self.admissions.max(prior_rev).saturating_add(1);
        #[cfg(feature = "channel")]
        self.app_scopes.remove(&id);
        self.requests.retain(|&(a, b), _| a != id && b != id);
        self.relay_requests.retain(|&(a, b), _| a != id && b != id);
        if self.shared == Some(id) {
            self.shared = None;
            self.service_grant = None;
        }
        Ok(true)
    }

    /// Pass on frames in `scope` from peers without a grant, so that the caller
    /// can decide who may open a channel. It grants nothing: replies need
    /// [`Self::grant_app_scope`].
    #[cfg(feature = "channel")]
    pub fn listen_scope(&mut self, scope: crate::channel::AppScope, enabled: bool) -> Result<()> {
        if !enabled {
            self.listening.remove(&scope);
        } else if self.policy.permits_scope(scope) {
            self.listening.insert(scope);
        } else {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub fn peer_ids(&self) -> impl Iterator<Item = Id> + '_ {
        self.peers.keys().copied()
    }

    /// The card of a current contact, paired here or listed by the owner.
    pub fn peer_card(&self, id: Id) -> Option<&str> {
        Some(&self.peers.get(&id)?.peer.contact.card)
    }

    /// What this node lets `id` do. Does not wake a dormant contact.
    pub fn peer_access(&self, id: Id) -> Option<Access> {
        Some(self.peers.get(&id)?.peer.contact.access)
    }

    #[cfg(feature = "channel")]
    pub fn revoke_app_scope(&mut self, peer: Id, scope: crate::channel::AppScope) {
        if let Some(scopes) = self.app_scopes.get_mut(&peer) {
            scopes.remove(&scope);
            if scopes.is_empty() {
                self.app_scopes.remove(&peer);
            }
        }
    }

    #[cfg(feature = "channel")]
    pub fn has_app_scope(&self, peer: Id, scope: crate::channel::AppScope) -> bool {
        self.app_scopes
            .get(&peer)
            .is_some_and(|scopes| scopes.contains(&scope))
    }

    /// Re-initiate the outbound Noise session for a peer reconnecting from a
    /// new socket address, advancing `path_revision` to fence stale channels.
    #[cfg(feature = "channel")]
    pub fn refresh_channel_peer_outbound(
        &mut self,
        id: Id,
        address: SocketAddr,
        now: Instant,
    ) -> Option<u64> {
        let entry = self.peers.get_mut(&id)?;
        entry.link.clear_outbound();
        entry.path_revision = entry.path_revision.wrapping_add(1);
        entry.learned = Some((address, now));
        Some(entry.path_revision)
    }

    pub fn peer_public_key(&self, id: Id) -> Option<[u8; 32]> {
        self.peers.get(&id).map(|entry| entry.peer.key)
    }

    pub fn is_peer_live(&self, id: Id, now: Instant) -> bool {
        self.directory.authorized(now)
            && self
                .peers
                .get(&id)
                .is_some_and(|entry| entry.selected(now).live(now))
    }

    #[cfg(feature = "channel")]
    pub fn send_channel_frame(
        &mut self,
        to: Id,
        scope: crate::channel::AppScope,
        frame_bytes: &[u8],
        now: Instant,
    ) -> Result<(Datagram, u64)> {
        self.channel_route(to, scope, frame_bytes, now, ChannelRoute::Automatic)
    }

    /// Route over an application carrier using the negotiated primary session.
    /// The returned bytes must be dispatched only to the specified peer.
    #[cfg(feature = "channel")]
    pub fn channel_route(
        &mut self,
        to: Id,
        scope: crate::channel::AppScope,
        frame_bytes: &[u8],
        now: Instant,
        route: ChannelRoute,
    ) -> Result<(Datagram, u64)> {
        if !self.directory.authorized(now) || !self.has_app_scope(to, scope) {
            return Err(Error::Denied);
        }
        if !Self::valid_channel(frame_bytes) {
            return Err(Error::Packet);
        }
        let rev = self.peer_path_revision(to).ok_or(Error::Denied)?;
        let mut payload = Vec::with_capacity(2 + frame_bytes.len());
        payload.push(CHANNEL);
        payload.push(scope.wire_tag());
        payload.extend_from_slice(frame_bytes);
        let dgram = match route {
            ChannelRoute::Automatic => self.seal_plain(to, CHANNEL, &payload, now)?,
            ChannelRoute::Carrier => self.carried(to, CHANNEL, &payload, now)?,
            ChannelRoute::Primary => {
                let Datagram(_, bytes) = self.carried(to, CHANNEL, &payload, now)?;
                self.wrap(to, bytes, None, now)?
            }
        };
        Ok((dgram, rev))
    }

    #[cfg(feature = "channel")]
    fn valid_channel(bytes: &[u8]) -> bool {
        use crate::channel::routed;
        if bytes.starts_with(routed::PREFIX) {
            routed::Packet::decode(bytes).is_ok()
        } else {
            bytes.len() <= crate::channel::MAX_ENCODED_FRAME
        }
    }

    fn readiness(&self, peer: &Entry, now: Instant) -> PeerState {
        let link = peer.selected(now);
        if link.rejected(now) {
            PeerState::Incompatible
        } else if !link.live(now) {
            PeerState::Connecting
        } else if !self.directory.authorized(now) {
            PeerState::AwaitingDirectory
        } else {
            PeerState::Online
        }
    }

    pub fn status(&self, now: Instant) -> Vec<Status> {
        self.peers
            .iter()
            .map(|(&id, peer)| self.describe(id, peer, now))
            .collect()
    }

    /// Resolve a single peer without allocating diagnostics for the entire mesh.
    pub fn peer_status(&self, id: Id, now: Instant) -> Option<Status> {
        self.peers.get(&id).map(|peer| self.describe(id, peer, now))
    }

    fn describe(&self, id: Id, peer: &Entry, now: Instant) -> Status {
        let authorized = self.directory.authorized(now);
        let managed = self.is_managed();
        let plan = &self.config.address_plan;
        let state = self.readiness(peer, now);
        Status {
            id: id.text(),
            name: peer.peer.contact.name.clone(),
            address: plan.ipv4_of(id).to_string(),
            ipv6: plan.ipv6_of(id).to_string(),
            mac: plan.hardware_of(id),
            online: state == PeerState::Online,
            state,
            negotiated: peer.selected(now).selection(now),
            automatic: peer.shortcut.is_some(),
            relayed: (managed || peer.peer.via.is_some()) && !peer.use_direct(now),
            direct_check: (managed && !peer.use_direct(now) && peer.link.live(now)).then(|| {
                match peer
                    .candidate
                    .or(peer.candidate_ipv6)
                    .map(|(addr, _)| addr.ip())
                {
                    Some(IpAddr::V4(addr)) if addr.is_private() => DirectCheck::Local,
                    Some(_) => DirectCheck::Internet,
                    None if peer.remote_epoch.is_none() => DirectCheck::WaitingForPeer,
                    None => DirectCheck::NoMatch,
                }
            }),
            service_grant: authorized
                && managed
                && self.can_reach_service(id, now)
                && peer.selected(now).service_grant(now).is_some(),
            gateway: self.can_reach_service(id, now),
            path_revision: self.peer_path_revision(id).unwrap_or_default(),
            access: if authorized {
                peer.peer.contact.access
            } else {
                Access::Services
            },
            latency_ms: peer.selected(now).latency(now),
            via: peer.peer.contact.via.clone(),
            meet: peer.peer.contact.meet.clone(),
            endpoint: peer.direct(),
        }
    }

    fn wrap(
        &mut self,
        to: Id,
        packet: Vec<u8>,
        address: Option<SocketAddr>,
        now: Instant,
    ) -> Result<Datagram> {
        let peer = self.peers.get(&to).ok_or(Error::Denied)?;
        match peer.peer.via {
            None => {
                let to = if let Some(addr) = address.or_else(|| {
                    if self.is_managed() {
                        peer.peer.contact.endpoint
                    } else {
                        peer.direct()
                    }
                }) {
                    addr
                } else if Packet::parse(&packet)?.is_hello() {
                    if peer.peer.meet.is_some() {
                        peer.candidate.ok_or(Error::Unavailable)?.0
                    } else if self.config.local_discovery {
                        peer.nearby.ok_or(Error::Unavailable)?
                    } else {
                        SocketAddr::from((Ipv4Addr::BROADCAST, self.config.port_plan.mesh_udp))
                    }
                } else {
                    return Err(Error::Unavailable);
                };
                Ok(Datagram(to, packet))
            }
            // The owner relay is gone but its directory is still valid. The
            // embedding carries this frame over the pair's own meeting room.
            Some(_) if self.owner_offline(now) => {
                Ok(Datagram(self.config.port_plan.switch_marker(), packet))
            }
            Some(via) => self.envelope(via, RELAY, &packet, now),
        }
    }

    fn envelope(&mut self, to: Id, tag: u8, data: &[u8], now: Instant) -> Result<Datagram> {
        let mut plain = Vec::with_capacity(data.len() + 1);
        plain.push(tag);
        plain.extend_from_slice(data);
        self.seal_plain(to, tag, &plain, now)
    }
    fn seal_plain(&mut self, to: Id, tag: u8, plain: &[u8], now: Instant) -> Result<Datagram> {
        let peer = self.peers.get_mut(&to).ok_or(Error::Denied)?;
        if !peer.selected(now).permits(tag, now) {
            return Err(Error::Unavailable);
        }
        if matches!(tag, RELAY | FORWARD) && peer.peer.via.is_some() {
            return Err(Error::Denied);
        }
        if peer.use_direct(now)
            && let (Some(link), Some((endpoint, _))) = (&mut peer.shortcut, peer.learned)
        {
            return Ok(Datagram(
                endpoint,
                link.seal(self.identity.id, to, plain, now)?,
            ));
        }
        let packet = peer.link.seal(self.identity.id, to, plain, now)?;
        self.wrap(to, packet, None, now)
    }

    /// Seal any content as an authenticated peer, for adversarial tests.
    #[cfg(feature = "simulation")]
    pub fn seal_unchecked(&mut self, to: Id, plain: &[u8], now: Instant) -> Result<Datagram> {
        let peer = self.peers.get_mut(&to).ok_or(Error::Denied)?;
        let packet = peer.link.seal(self.identity.id, to, plain, now)?;
        self.wrap(to, packet, None, now)
    }

    fn carried(&mut self, to: Id, tag: u8, body: &[u8], now: Instant) -> Result<Datagram> {
        if !self.is_managed()
            || !self.directory.authorized(now)
            || self.policy != HostPolicy::Standard
        {
            return Err(Error::Denied);
        }
        let peer = self.peers.get_mut(&to).ok_or(Error::Denied)?;
        if !peer.link.live(now) || !peer.link.permits(tag, now) {
            return Err(Error::Unavailable);
        }
        Ok(Datagram(
            carrier_address(to),
            peer.link.seal(self.identity.id, to, body, now)?,
        ))
    }
    /// Tell every connected peer that this node is leaving, so none of them
    /// waits for a timeout. Send these last: no session survives the call.
    pub fn farewell(&mut self, now: Instant) -> Vec<Datagram> {
        let mut result = Vec::new();
        for id in self.peers.keys().copied().collect::<Vec<_>>() {
            let Some(entry) = self.peers.get_mut(&id) else {
                continue;
            };
            if let (Some(link), Some((address, _))) = (&mut entry.shortcut, entry.learned)
                && link.live(now)
                && let Ok(bytes) = link.seal(self.identity.id, id, &[BYE], now)
            {
                result.push(Datagram(address, bytes));
            }
            if entry.link.live(now)
                && let Ok(bytes) = entry.link.seal(self.identity.id, id, &[BYE], now)
                && let Ok(datagram) = self.wrap(id, bytes, None, now)
            {
                result.push(datagram);
            }
        }
        // Sessions relayed through another peer needed its link above.
        for entry in self.peers.values_mut() {
            entry.link.reset();
            if entry.shortcut.is_some() {
                entry.renew_shortcut();
            }
        }
        result
    }

    /// True when the mesh would normally use the negotiated UDP shortcut.
    pub fn uses_shortcut(&self, to: Id, now: Instant) -> bool {
        self.peers.get(&to).is_some_and(|p| p.use_direct(now))
    }
    /// Probe the primary leg independently of UDP reachability.
    pub fn primary_probe(&mut self, to: Id, token: [u8; 16], now: Instant) -> Result<Datagram> {
        let Datagram(_, bytes) = self.carrier_probe(to, token, 96, now)?;
        self.wrap(to, bytes, None, now)
    }
    /// Probe a managed primary session over the embedding application's carrier.
    pub fn carrier_probe(
        &mut self,
        to: Id,
        token: [u8; 16],
        size: usize,
        now: Instant,
    ) -> Result<Datagram> {
        if !(96..=DATAGRAM).contains(&size) {
            return Err(Error::Packet);
        }
        let mut body = vec![0; size - link::HEADER - 16];
        body[0] = PROBE;
        body[1..17].copy_from_slice(&token);
        self.carried(to, PROBE, &body, now)
    }

    /// Make a padded, authenticated echo request on a pinned direct carrier.
    pub fn path_probe(
        &mut self,
        to: Id,
        token: [u8; 16],
        size: usize,
        now: Instant,
    ) -> Result<Datagram> {
        if !(96..=DATAGRAM).contains(&size)
            || !self.directory.authorized(now)
            || self.policy != HostPolicy::Standard
            || self.peers.get(&to).is_none_or(|e| {
                (!self.is_managed() && e.peer.contact.endpoint.is_none())
                    || !e.selected(now).live(now)
            })
        {
            return Err(Error::Denied);
        }
        let mut body = vec![0; size - link::HEADER - 16];
        body[0] = PROBE;
        body[1..17].copy_from_slice(&token);
        self.seal_plain(to, PROBE, &body, now)
    }

    pub fn tick(&mut self, now: Instant) -> Vec<Datagram> {
        let mut result = Vec::new();
        self.refresh_roster(now, &mut result);
        self.prove_paths(now, &mut result);
        let managed = self.is_managed();
        let wake = self.owner_offline(now) && self.peers.len() <= ROOM_LIMIT + 1;
        if managed {
            self.announce_hints(now, &mut result);
        }
        self.relay_requests
            .retain(|_, at| now.saturating_duration_since(*at) < Duration::from_secs(30));
        self.requests
            .retain(|_, at| now.saturating_duration_since(*at) < Duration::from_secs(10));
        for id in self.peers.keys().copied().collect::<Vec<_>>() {
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            // Nobody can deliver a connection hint while the owner is away.
            peer.dormant &= !wake;
            if peer.dormant {
                continue;
            }
            if peer
                .learned
                .is_some_and(|(_, at)| now.saturating_duration_since(at) >= Duration::from_secs(30))
            {
                peer.learned = None;
            }
            let gateway = self.directory.authorized(now)
                && (self.gateway || self.shared == Some(id))
                && peer.peer.contact.access.service();
            let gateway = gateway && peer.selected(now).permits(REQUEST, now);
            let mut ad = Zeroizing::new(vec![0, u8::from(gateway)]);
            if gateway {
                if self.shared == Some(id)
                    && let Some(key) = &self.service_grant
                {
                    ad[1] = 2;
                    ad.extend_from_slice(key.as_slice());
                } else if managed
                    && self.gateway
                    && let Some(key) = &self.fleet_service_grant
                {
                    ad[1] = 2;
                    ad.extend_from_slice(key.as_slice());
                }
            }
            if managed
                && peer.candidate.is_some_and(|(_, t)| {
                    now.saturating_duration_since(t) >= Duration::from_secs(25)
                })
            {
                peer.candidate = None;
            }
            if peer
                .candidate_ipv6
                .is_some_and(|(_, t)| now.saturating_duration_since(t) >= Duration::from_secs(25))
            {
                peer.candidate_ipv6 = None;
            }
            let mut introduce = None;
            if !managed
                && let Some(helper) = peer.helper()
                && peer.learned.is_none()
                && peer
                    .candidate
                    .is_none_or(|(_, at)| now.duration_since(at) >= Duration::from_secs(10))
            {
                peer.candidate = None;
                if peer
                    .asked
                    .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(3))
                {
                    peer.asked = Some(now);
                    introduce = Some(helper);
                }
            }
            let targets = match peer.learned {
                Some(learned) => [Some(learned), None],
                None => [peer.candidate, peer.candidate_ipv6],
            };
            if let Some(link) = &mut peer.shortcut
                && targets.iter().any(Option::is_some)
                && let Ok(Some(bytes)) = link.tick(&self.identity, &peer.peer, now, &ad)
                && (peer.learned.is_some() || Packet::parse(&bytes).is_ok_and(|p| p.is_hello()))
            {
                for (address, _) in targets.into_iter().flatten() {
                    result.push(Datagram(address, bytes.clone()));
                }
            }
            let main = if peer.direct().is_some()
                || peer.candidate.is_some()
                || peer.nearby.is_some()
                || peer.peer.via.is_some()
                || (!self.config.local_discovery && peer.peer.meet.is_none())
            {
                peer.link
                    .tick(&self.identity, &peer.peer, now, &ad)
                    .ok()
                    .flatten()
            } else {
                None
            };
            if let Some(helper) = introduce
                && let Ok(request) = self.envelope(helper, MEET, id.as_bytes(), now)
            {
                result.push(request);
            }
            if let Some(bytes) = main
                && let Ok(datagram) = self.wrap(id, bytes, None, now)
            {
                result.push(datagram);
            }
        }
        result
    }

    pub fn transmit(&mut self, layer: Layer, data: &[u8], now: Instant) -> Vec<Datagram> {
        if !self.directory.authorized(now) {
            return Vec::new();
        }
        if layer != Layer::Ip && self.policy != HostPolicy::Standard {
            return Vec::new();
        }
        let tag = if layer == Layer::Ip { IP } else { ETHERNET };
        let plan = &self.config.address_plan;
        let targets: Vec<_> = self
            .peers
            .iter()
            .filter_map(|(&id, p)| {
                (p.peer.contact.access.packets()
                    && self.policy.permits_ip(p.use_direct(now))
                    && p.selected(now).live(now)
                    && layer.permits(plan, data, self.identity.id, id))
                .then_some(id)
            })
            .collect();
        targets
            .into_iter()
            .filter_map(|id| self.envelope(id, tag, data, now).ok())
            .collect()
    }

    pub fn receive(&mut self, address: SocketAddr, bytes: &[u8], now: Instant) -> Result<Action> {
        self.process(address, None, Packet::parse(bytes)?, now, false)
    }

    /// Accept encrypted application data only. Enrollment, link establishment
    /// and membership remain exclusively on the managed network.
    #[cfg(feature = "channel")]
    pub fn receive_carried(&mut self, bytes: &[u8], now: Instant) -> Result<Action> {
        let packet = Packet::parse(bytes)?;
        let peer = self.peers.get(&packet.from).ok_or(Error::Denied)?;
        if !self.is_managed()
            || !self.directory.authorized(now)
            || self.policy != HostPolicy::Standard
            || bytes[36] != 2
            || peer.link.selection(now).is_none()
        {
            return Err(Error::Denied);
        }
        self.process(
            self.config.port_plan.switch_marker(),
            peer.peer.via,
            packet,
            now,
            true,
        )
    }

    fn process(
        &mut self,
        address: SocketAddr,
        via: Option<Id>,
        packet: Packet<'_>,
        now: Instant,
        carried: bool,
    ) -> Result<Action> {
        let from = packet.from;
        if packet.to != self.identity.id {
            return Err(Error::Denied);
        }
        let managed = self.is_managed();
        let switch_marker = self.config.port_plan.switch_marker();
        let entry = self.peers.get_mut(&from).ok_or(Error::Denied)?;
        let direct = via.is_none()
            && if managed {
                address != switch_marker
            } else {
                entry.peer.via.is_some()
            };
        let learn = via.is_none() && (!managed || direct);
        // Members can meet without the owner. The pair's own Noise link
        // authenticates the frame whichever relay delivered it.
        let room = managed && !direct && via.is_none() && entry.peer.via.is_some();
        let active = if direct {
            entry.shortcut.as_deref_mut().ok_or(Error::Denied)?
        } else if entry.peer.via == via || room {
            &mut entry.link
        } else {
            return Err(Error::Denied);
        };
        let was_live = active.live(now);
        let received = active.receive(&self.identity, &entry.peer, &packet, now)?;
        entry.dormant = false;
        if managed && !was_live && active.live(now) {
            if let Directory::Owner { next, .. } = &mut self.directory {
                *next = None;
            }
            if !direct {
                self.next_hints = None;
            }
        }
        let data = match received {
            Event::Reply(bytes) if direct || room => {
                return Ok(Action::Send(Datagram(address, bytes)));
            }
            Event::Reply(bytes) => {
                return self.wrap(from, bytes, Some(address), now).map(Action::Send);
            }
            Event::Established(requested_at) => {
                if learn && entry.learned.is_none_or(|(_, at)| at <= requested_at) {
                    entry.confirmed(address, now);
                }
                return Ok(Action::None);
            }
            Event::Data { bytes, newest } => {
                if learn && newest {
                    entry.confirmed(address, now);
                }
                bytes
            }
        };
        let (&kind, body) = data.split_first().ok_or(Error::Packet)?;
        if carried && !matches!(kind, PROBE | CHANNEL) {
            return Err(Error::Denied);
        }
        if kind != 0
            && !(if direct {
                entry.shortcut.as_deref().ok_or(Error::Denied)?
            } else {
                &entry.link
            })
            .permits(kind, now)
        {
            return Err(Error::Denied);
        }
        if matches!(kind, IP | ETHERNET | REQUEST | RESPONSE | FORWARD | RELAY)
            && !self.directory.authorized(now)
        {
            return Err(Error::Denied);
        }
        if self.policy != HostPolicy::Standard
            && (matches!(kind, FORWARD | RELAY | ETHERNET | REQUEST | RESPONSE)
                || (kind == IP
                    && (!self.policy.permits_ip(direct) || (direct && !entry.use_direct(now)))))
        {
            return Err(Error::Denied);
        }
        match kind {
            0 if body.len() == 1 && body[0] <= 1 => Ok(Action::None),
            0 if managed && body.len() == 17 && body[0] == 2 => Ok(Action::None),
            BYE if body.is_empty() => {
                self.disconnect(from, now);
                Ok(Action::None)
            }
            PATHS if managed && !direct => {
                let order = (packet.token, packet.sequence);
                self.learn_hints(from, body, order, now)
            }
            IP | ETHERNET => {
                let layer = if kind == IP {
                    Layer::Ip
                } else {
                    Layer::Ethernet
                };
                if !entry.peer.contact.access.packets()
                    || !layer.permits(&self.config.address_plan, body, from, self.identity.id)
                {
                    return Err(Error::Denied);
                }
                Ok(Action::Frame(layer, body.to_vec()))
            }
            DIRECTORY if via.is_none() => self.roster_page(from, body, packet.token, direct, now),
            members::DELTA if via.is_none() => self.receive_delta(from, body, now),
            PROBE | SAMPLE
                if self.policy == HostPolicy::Standard
                    && self.directory.authorized(now)
                    && (managed || (via.is_none() && entry.peer.contact.endpoint.is_some())) =>
            {
                let (token, pad) = body.split_first_chunk::<16>().ok_or(Error::Packet)?;
                if kind == SAMPLE && pad.is_empty() {
                    if direct && entry.suspect.is_some_and(|(_, asked)| asked == *token) {
                        entry.suspect = None;
                    }
                    return Ok(Action::PathSample {
                        peer: from,
                        token: *token,
                    });
                }
                if kind != PROBE
                    || data.len() + link::HEADER + 16 < 96
                    || pad.iter().any(|&b| b != 0)
                {
                    return Err(Error::Packet);
                }
                self.envelope(from, SAMPLE, token, now).map(Action::Send)
            }
            members::INTEREST if via.is_none() => self.receive_interest(from, body, now),
            members::APPLIED if via.is_none() => self.applied(from, body),
            MEET if !managed && via.is_none() && self.config.relay => {
                self.introduce(from, body, now)
            }
            ENDPOINT if !managed && via.is_none() => self.candidate(from, body, now),
            RELAY if via.is_none() && self.config.relay => {
                let inner = Packet::parse(body)?;
                if inner.from != from
                    || inner.to == from
                    || self
                        .interests
                        .as_ref()
                        .is_some_and(|g| !g.contains(from, inner.to))
                {
                    return Err(Error::Denied);
                }
                if !self.reciprocal_relay(from, inner.to, now)? {
                    if inner.is_hello() {
                        return self.interest(from, inner.to, now);
                    }
                    return Ok(Action::None);
                }
                let datagram = self.envelope(inner.to, FORWARD, body, now)?;
                self.forwarded = self.forwarded.saturating_add(1);
                Ok(Action::Send(datagram))
            }
            FORWARD if via.is_none() => {
                self.process(address, Some(from), Packet::parse(body)?, now, false)
            }
            REQUEST | RESPONSE
                if entry.peer.contact.access.service() && body.len() <= MAX_SERVICE_DATAGRAM =>
            {
                Ok(Action::Service {
                    from,
                    reply: kind == RESPONSE,
                    body: body.to_vec(),
                })
            }
            #[cfg(feature = "channel")]
            CHANNEL if self.directory.authorized(now) => {
                let (&scope_tag, frame_bytes) = body.split_first().ok_or(Error::Packet)?;
                let scope = crate::channel::AppScope::from_wire_tag(scope_tag)?;
                if !(self.has_app_scope(from, scope) || self.listening.contains(&scope))
                    || !Self::valid_channel(frame_bytes)
                {
                    return Err(Error::Denied);
                }
                let path_revision = self.peer_path_revision(from).ok_or(Error::Denied)?;
                Ok(Action::Channel {
                    from,
                    scope,
                    path_revision,
                    body: frame_bytes.to_vec(),
                })
            }
            _ => Err(Error::Denied),
        }
    }
}

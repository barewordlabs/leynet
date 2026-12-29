//! One running network, opened from the private folder.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use leynet_host::{
    DeploymentProfile, Error, FileStorage, Health, HealthState, HostConfig, LeyNet, Notice,
    NoticeCode, PairCode, Peer, PendingApproval, ResourceBudget, ServiceClient, Snapshot,
    identity::Id,
    meeting::Server,
    mesh::{Access, Status},
};
use tokio::sync::OwnedMutexGuard;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::grants::{self, GrantStore};
use crate::home::{Home, LoadedIdentity, Settings};
use crate::serve::Call;
use crate::transfers::Transfers;
use crate::{Failure, Result};

/// Where a device takes file offers and requests for shared services. The
/// name includes its ID because a service has one serving side per pair.
pub fn control(id: &str) -> String {
    format!("leynet.control.{id}")
}

/// Calls one service of one device. It has one calling side here, which
/// everything that needs the service shares.
pub struct Caller {
    pub client: tokio::sync::Mutex<Option<ServiceClient>>,
    /// A call beyond the limit of a service fails, so it waits here instead.
    pub turns: tokio::sync::Semaphore,
}

/// What somebody can always call the device that owns the network.
pub const OWNER: &str = "owner";
/// How long a process that has just started looks for its owner before it uses the
/// names from the last time.
const LOOK: Duration = Duration::from_secs(2);
/// How long somebody waits who asks for a device by its name.
pub const NAMES: Duration = Duration::from_secs(4);
/// What to do about a network without other devices, and about no network.
const ALONE: &str = "Run leynet invite here and leynet join on the other device.";
pub const OUTSIDE: &str =
    "Run leynet invite on the owner's device, and leynet join with its code on this one.";

/// How long a new invitation waits for the last one to be taken back.
const TURN: Duration = Duration::from_secs(1);

/// An invitation that waits for its device. However the command ends that made
/// it, the invitation is taken back with this value, and no other one ever is.
pub struct Invitation(Arc<Waiting>);

pub struct Waiting {
    net: LeyNet,
    /// Free again once the invitation is gone.
    turn: Option<OwnedMutexGuard<()>>,
}

impl Invitation {
    /// Wait for a device that knows the code.
    pub async fn review(&self) -> Result<PendingApproval> {
        self.0.net.review().await.map_err(|e| match e {
            Error::Cancelled => "This invitation was withdrawn.".into(),
            e => e.into(),
        })
    }
    /// To withdraw it from somewhere else. It leads nowhere once it is over.
    pub fn watch(&self) -> Weak<Waiting> {
        Arc::downgrade(&self.0)
    }
}

impl Waiting {
    /// Also withdraws an approval that is not saved yet.
    pub async fn withdraw(&self) {
        let _ = self.net.cancel_invite().await;
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let (net, turn) = (self.net.clone(), self.turn.take());
        // Without a runtime the network is gone too, and the invitation with it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = net.cancel_invite().await;
                drop(turn);
            });
        }
    }
}

/// How long a new connection waits for the place of one that is just ending.
const PLACE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Running {
    devices: Mutex<HashMap<Id, usize>>,
    ended: tokio::sync::Notify,
}

/// Counts the connections with each device, in both directions. Each of them
/// needs a channel, and an accepted one without a channel would only hang.
pub struct Tunnels {
    total: usize,
    each: usize,
    running: Arc<Running>,
}

/// Room for one connection. It is free again once this value is dropped.
pub struct Tunnel(Id, Arc<Running>);

impl Tunnels {
    fn new(budget: ResourceBudget) -> Self {
        // Commands, limits, files and folders need channels as well.
        let part = |channels: usize| (channels - channels / 4).max(1);
        Self {
            total: part(budget.channels),
            each: part(budget.channels_per_peer),
            running: Arc::default(),
        }
    }
    /// None if this device has too many connections already.
    async fn open(&self, peer: Id) -> Option<Tunnel> {
        self.wait(peer, 0).await
    }
    /// The same for a connection that the other device asks for. That one can
    /// notice the end of an earlier connection first, so it gets some more room.
    pub async fn accept(&self, peer: Id) -> Result<Tunnel> {
        self.wait(peer, self.each / 8).await.ok_or_else(|| {
            Failure::Message(format!(
                "That device has too many connections open. There can be {} with one device.",
                self.each
            ))
        })
    }
    /// A program that opens the next connection right after the last one ended is
    /// a little faster than the end of that.
    async fn wait(&self, peer: Id, more: usize) -> Option<Tunnel> {
        let place = async {
            loop {
                let ended = self.running.ended.notified();
                tokio::pin!(ended);
                ended.as_mut().enable();
                if let Some(tunnel) = self.take(peer, more) {
                    return tunnel;
                }
                ended.await;
            }
        };
        tokio::time::timeout(PLACE, place).await.ok()
    }
    /// The more connections a device has, the more places have to be left for the
    /// others. So a few devices cannot take all of them together.
    fn take(&self, peer: Id, more: usize) -> Option<Tunnel> {
        let mut running = self.running.devices.lock().ok()?;
        let here = running.get(&peer).copied().unwrap_or(0);
        let left = (self.total + more).saturating_sub(running.values().sum());
        if here >= self.each + more || here >= 2 * left {
            return None;
        }
        running.insert(peer, here + 1);
        Some(Tunnel(peer, self.running.clone()))
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Ok(mut running) = self.1.devices.lock()
            && let Some(count) = running.get_mut(&self.0)
        {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.0);
            }
        }
        self.1.ended.notify_waiters();
    }
}

pub struct Node {
    pub transfers: Transfers,
    pub grants: Arc<GrantStore>,
    pub tunnels: Tunnels,
    pub opened: Instant,
    pub outgoing: tokio::sync::Semaphore,
    pub arrivals: std::sync::Mutex<HashMap<std::path::PathBuf, tokio::task::AbortHandle>>,
    /// Names of the pipes that wait here or are in use.
    pub pipes: Arc<std::sync::Mutex<BTreeSet<String>>>,
    services: Mutex<HashMap<String, Arc<Caller>>>,
    /// What there is to say about the folders that this process syncs.
    pub syncs: crate::sync::Reports,
    pub net: LeyNet,
    /// Held while an invitation waits. A network has one at a time.
    inviting: Arc<tokio::sync::Mutex<()>>,
    station: tokio::sync::Mutex<Option<Server>>,
    /// The meeting point of the network that this device created, even if no other
    /// device joined yet.
    created: Option<String>,
    /// Ends with this value. The task holds the network open otherwise.
    _current: JoinSet<()>,
}

impl Node {
    // Leave channels for incoming work, control services and tunnels.
    fn limit(slots: usize) -> usize {
        (slots / 4).clamp(1, 8)
    }
    pub fn parallelism(&self) -> usize {
        Self::limit(self.net.resource_budget().channels)
    }
    pub async fn open(home: &Home) -> Result<Self> {
        Self::open_with_identity(home, None).await
    }
    pub async fn open_with_identity(
        home: &Home,
        preloaded: Option<LoadedIdentity>,
    ) -> Result<Self> {
        Self::open_configured(home, home.settings()?, preloaded).await
    }
    pub async fn open_configured(
        home: &Home,
        settings: Settings,
        preloaded: Option<LoadedIdentity>,
    ) -> Result<Self> {
        let loaded = match preloaded {
            Some(loaded) => loaded,
            None => home.identity()?,
        };
        let storage = FileStorage::open(home.network()).map_err(|e| match e {
            Error::State => Failure::from(
                "Another leynet command is using this network. Wait for it or stop it.",
            ),
            other => other.into(),
        })?;
        let transfers = Transfers::open(home)?;
        let grants = Arc::new(GrantStore::open(home)?);
        let mut station = None;
        if settings.lan
            && let Some(endpoint) = &settings.meeting
        {
            let address = endpoint.parse().map_err(|_| Error::Configuration)?;
            station = Some(Server::bind(address).map_err(|e| {
                Failure::Message(format!(
                    "Could not listen on {address}. Check that this device still has that address. ({e})"
                ))
            })?);
        }
        let mut builder = LeyNet::builder();
        builder = if loaded.wrapped {
            builder.wrapped_identity(loaded.identity)
        } else {
            builder.identity(loaded.identity)
        };
        let offline_secs = settings
            .offline_hours
            .checked_mul(3600)
            .ok_or(Error::Configuration)?;
        builder = builder
            .namespace("leynet.cli")
            .storage(storage)
            .config(HostConfig {
                stun: settings.stun,
                relay_fallback: settings.backup_relay,
                meeting_pass: settings.meeting_pass,
                port_mapping: settings.port_mapping,
                ..HostConfig::default()
            })
            .profile(DeploymentProfile::Server)
            .offline_window(Duration::from_secs(offline_secs));
        if let Some(meeting) = &settings.meeting {
            builder = builder.meeting(meeting);
        }
        let net = builder.build().await?;
        grants.obey(&net, settings.meeting.is_some())?;
        let mut current = JoinSet::new();
        current.spawn(grants::keep_current(net.clone(), grants.clone()));
        let budget = net.resource_budget();
        Ok(Self {
            net,
            outgoing: tokio::sync::Semaphore::new(Self::limit(budget.channels)),
            tunnels: Tunnels::new(budget),
            opened: Instant::now(),
            services: Default::default(),
            syncs: Default::default(),
            transfers,
            grants,
            arrivals: Default::default(),
            pipes: Default::default(),
            inviting: Default::default(),
            station: tokio::sync::Mutex::new(station),
            created: settings.meeting,
            _current: current,
        })
    }
    /// Room for one more connection with a device.
    pub async fn tunnel(&self, peer: &Peer) -> Result<Tunnel> {
        self.tunnels.open(peer.id()).await.ok_or_else(|| {
            Failure::Message(format!(
                "Too many connections are open. There can be {} with one device.",
                self.tunnels.each
            ))
        })
    }
    /// Create an invitation. It fails while another command waits with one, and
    /// leaves that alone.
    pub async fn invite(&self) -> Result<(Invitation, PairCode)> {
        let turn = tokio::time::timeout(TURN, self.inviting.clone().lock_owned())
            .await
            .map_err(|_| {
                Failure::from(
                    "Another invitation is still waiting for its device. Wait for it or stop it.",
                )
            })?;
        let net = self.net.clone();
        // In a task of its own, so that nobody who gives up in the middle leaves
        // an invitation behind.
        let creating = tokio::spawn(async move {
            let code = net.invite_with_access(ACCESS).await?;
            let turn = Some(turn);
            Ok::<_, Error>((Invitation(Arc::new(Waiting { net, turn })), code))
        });
        Ok(creating.await.map_err(|_| Error::State)??)
    }
    /// Why other devices may be unable to use the meeting point that this
    /// device hosts. None if it answers, or if the meeting point is elsewhere.
    pub async fn blocked(&self) -> Option<String> {
        let guard = self.station.lock().await;
        let station = guard.as_ref()?;
        if station.reachable(Duration::from_secs(8)).await {
            return None;
        }
        let advice = if cfg!(target_os = "macos") {
            "If macOS asks, allow leynet to accept incoming connections. Otherwise allow it \
             in System Settings, Network, Firewall, Options."
        } else {
            "Check that this device's firewall allows leynet."
        };
        Some(format!(
            "Other devices may not reach this one at {}. {advice}",
            station.address()
        ))
    }
    pub fn hosts(&self) -> Option<std::net::SocketAddr> {
        self.station
            .try_lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(Server::address))
    }
    pub async fn shutdown_station(&self) {
        let station = self.station.lock().await.take();
        if let Some(station) = station {
            let _ = station.shutdown().await;
        }
    }
    pub async fn close(self) {
        let _ = self.net.shutdown().await;
        self.shutdown_station().await;
    }

    /// Whether this device owns its network. None while it has not joined one.
    pub fn owns(&self, snapshot: &Snapshot) -> Option<bool> {
        snapshot.owner.or(self.created.is_some().then_some(true))
    }

    /// Everything about this device and its network, with the owner's names.
    pub fn snapshot(&self) -> Result<Snapshot> {
        let mut snapshot = self.net.snapshot()?;
        self.grants.name_devices(&mut snapshot.peers);
        Ok(snapshot)
    }
    /// The same for people and scripts. The library only knows of a network that
    /// has had an invitation, but `leynet create` made it before that.
    pub fn report(&self) -> Result<Snapshot> {
        let mut snapshot = self.snapshot()?;
        snapshot.owner = self.owns(&snapshot);
        snapshot.meeting = snapshot.meeting.or_else(|| self.created.clone());
        Ok(snapshot)
    }
    /// How this network is doing, in the words of this program.
    pub async fn health(&self) -> Result<Health> {
        let mut health = self.net.health().await?;
        let created = self.created.is_some();
        if health.state == HealthState::NotJoined && created {
            health.state = HealthState::Ready;
            health.summary = "Ready. No other devices yet.".into();
        }
        for notice in &mut health.notices {
            match notice.code {
                NoticeCode::NotJoined if !created => notice.detail = OUTSIDE.into(),
                NoticeCode::NotJoined | NoticeCode::NoDevices => {
                    *notice = Notice {
                        code: NoticeCode::NoDevices,
                        title: "Add a device".into(),
                        detail: ALONE.into(),
                    }
                }
                _ => {}
            }
        }
        if let Some(why) = self.grants.over(&self.net.snapshot()?.id) {
            health.state = HealthState::NotJoined;
            health.summary = why.into();
            let offline = [NoticeCode::WorkingOffline, NoticeCode::WaitingForOwner];
            health.notices.retain(|n| !offline.contains(&n.code));
            health.notices.push(Notice {
                code: NoticeCode::NotJoined,
                title: "Not in this network any more".into(),
                detail: crate::grants::REJOIN.into(),
            });
        }
        Ok(health)
    }
    /// Completes once this device does not belong to its network any more. The others do
    /// not answer it then, so nobody else ends its connections.
    pub async fn left(&self) {
        let mut over = 0;
        while over < 2 {
            tokio::time::sleep(crate::grants::WATCH).await;
            let own = self.net.snapshot().map(|snapshot| snapshot.id);
            over = match own.is_ok_and(|own| self.grants.over(&own).is_some()) {
                true => over + 1,
                false => 0,
            };
        }
    }
    /// Every other device in the network.
    pub fn devices(&self) -> Result<Vec<Status>> {
        Ok(self
            .snapshot()?
            .peers
            .into_iter()
            .filter(|p| p.access.service())
            .collect())
    }
    /// What people call a device. None if it is not in this network.
    pub fn name(&self, id: &str) -> Option<String> {
        let mut devices = self.devices().ok()?;
        let place = devices.iter().position(|d| d.id == id)?;
        Some(devices.swap_remove(place).name)
    }
    /// The ID of the owner, unless that is this device.
    pub fn owner_id(&self) -> Result<Option<String>> {
        Ok(self.net.owner()?.map(|peer| peer.id().text()))
    }
    /// Whether somebody means this device itself.
    pub fn is_this(&self, wanted: &str) -> Result<bool> {
        let snapshot = self.net.snapshot()?;
        let id = snapshot.id.as_str();
        Ok(wanted.eq_ignore_ascii_case(id)
            || wanted.eq_ignore_ascii_case(OWNER) && self.owns(&snapshot) == Some(true)
            || self
                .grants
                .own_name(id)
                .is_some_and(|name| name.eq_ignore_ascii_case(wanted)))
    }
    /// Fails if another device than `device` has this name already.
    pub fn is_free(&self, name: &str, device: Option<&str>) -> Result<()> {
        let mut others = self
            .devices()?
            .into_iter()
            .filter(|d| device != Some(&*d.id));
        let own = self.grants.own_name(&self.net.snapshot()?.id);
        let taken = others.any(|d| d.name.eq_ignore_ascii_case(name))
            || device.is_some() && own.is_some_and(|own| own.eq_ignore_ascii_case(name));
        match taken {
            true => Err(Failure::Message(format!(
                "Another device is called {name} already. Rename or remove that one first, or \
                 use another name."
            ))),
            false => Ok(()),
        }
    }
    /// Match a full name, the start of an identifier, or `owner`.
    pub fn find(&self, wanted: &str) -> Result<(Peer, Status)> {
        let mut devices = self.devices()?;
        match meant(&devices, self.owner_id()?.as_deref(), wanted) {
            Meant::One(place) => {
                let status = devices.swap_remove(place);
                Ok((self.net.peer(Id::parse(&status.id)?)?, status))
            }
            Meant::Nobody if self.is_this(wanted)? => {
                Err(Failure::Message(format!("{wanted} is this device.")))
            }
            Meant::Nobody if !self.grants.informed() => Err(Failure::Message(format!(
                "No device is called {wanted}. The owner has not told this device any names yet. \
                 Run leynet up on the owner's device, or use an ID from leynet status."
            ))),
            Meant::Nobody => Err(Failure::Message(format!(
                "No device is called {wanted}. Run leynet status to list them."
            ))),
            Meant::Several => Err(Failure::Message(format!(
                "Several devices match {wanted}. Use an ID from leynet status."
            ))),
        }
    }
    /// The same for somebody who can wait up to `limit`. A member may not have heard
    /// yet what its owner has changed, or may only be about to reach it.
    pub async fn find_soon(&self, wanted: &str, limit: Duration) -> Result<(Peer, Status)> {
        let asked = Instant::now();
        // These two never move to another device, but a name can.
        let lasting = is_id(wanted) || wanted.eq_ignore_ascii_case(OWNER);
        let member = self.net.snapshot()?.owner == Some(false);
        loop {
            let found = self.find(wanted);
            let (online, age) = (grants::owner_online(&self.net), self.opened.elapsed());
            let settled = match &found {
                Ok(_) => {
                    let enough = if online { NAMES } else { LOOK };
                    lasting || self.grants.answered() || age >= enough
                }
                Err(_) if self.grants.answered_since(asked) => {
                    let own = self.net.snapshot()?.id;
                    self.grants.all_there(&self.devices()?, &own)
                }
                Err(_) => !online && age >= limit,
            };
            if !member || settled || asked.elapsed() >= limit {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    /// Give every device a moment to connect, and the owner to say what is new.
    pub async fn settle(&self, limit: Duration) -> Result<()> {
        let end = Instant::now() + limit;
        let member = self.net.snapshot()?.owner == Some(false);
        while (self.devices()?.iter().any(|d| !d.online) || member && !self.grants.answered())
            && Instant::now() < end
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }
    pub async fn online(&self, peer: &Peer, name: &str) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(20);
        while !peer.status()?.online {
            if Instant::now() >= end {
                return Err(Failure::Message(format!(
                    "{name} is not connected. Check that it is running leynet up."
                )));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }
    /// The calling side of a service. Its name says for which device it is.
    pub fn caller(&self, service: &str) -> Result<Arc<Caller>> {
        let mut services = self.services.lock().map_err(|_| Error::State)?;
        if let Some(caller) = services.get(service) {
            return Ok(caller.clone());
        }
        // The other device can count a call a moment longer than this one.
        let limit = self.net.resource_budget().calls_per_service;
        let caller = Arc::new(Caller {
            client: Default::default(),
            turns: tokio::sync::Semaphore::new((limit - limit / 4).max(1)),
        });
        services.insert(service.to_owned(), caller.clone());
        Ok(caller)
    }
    /// Put a request to another device. Try again while the path settles.
    pub async fn ask(&self, peer: &Peer, status: &Status, call: &Call) -> Result<u32> {
        let service_name = control(&status.id);
        // Not everybody who asks knows the owner's name for it.
        let name = self.name(&status.id);
        let name = name.as_deref().unwrap_or(&status.name);
        let caller = self.caller(&service_name)?;
        let end = Instant::now() + Duration::from_secs(20);
        let _turn = tokio::time::timeout_at(end, caller.turns.acquire())
            .await
            .map_err(|_| Error::ServiceUnavailable)?
            .map_err(|_| Error::State)?;
        loop {
            self.online(peer, name).await?;
            let service = async {
                let mut client = caller.client.lock().await;
                if client.is_none() {
                    *client = Some(peer.service_client(&service_name).await?);
                }
                client.clone().ok_or(Error::State)
            };
            let error = match tokio::time::timeout_at(end, service).await {
                Ok(Ok(service)) => match call.ask(&service).await {
                    Err(e) if e.passing() => e,
                    result => return result,
                },
                Ok(Err(e)) => e.into(),
                Err(_) => Error::ServiceUnavailable.into(),
            };
            if Instant::now() >= end || !error.passing() {
                return Err(match error {
                    Failure::Network(Error::ServiceUnavailable | Error::Unavailable) => {
                        Failure::Message(format!("{name} is not running leynet up."))
                    }
                    other => other,
                });
            }
            caller.client.lock().await.take();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

pub const ACCESS: Access = Access::Services;

/// Whether this is a complete ID, of whatever device.
pub fn is_id(text: &str) -> bool {
    Id::parse(text).is_ok()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Meant {
    /// The place in the list.
    One(usize),
    Several,
    Nobody,
}

/// Which of the devices somebody means. Names come from the owner and can look
/// like anything, so none of them stands in for an ID or for the owner. Where two
/// devices are possible it is nobody's guess.
pub fn meant(devices: &[Status], owner: Option<&str>, wanted: &str) -> Meant {
    let start = wanted.to_ascii_lowercase();
    let id = match owner {
        Some(owner) if start == OWNER => Some(owner),
        _ => is_id(&start).then_some(start.as_str()),
    };
    if let Some(id) = id {
        let place = devices.iter().position(|d| d.id == id);
        return place.map_or(Meant::Nobody, Meant::One);
    }
    let matches = |d: &Status| {
        d.name.eq_ignore_ascii_case(wanted) || start.len() >= 4 && d.id.starts_with(&start)
    };
    let mut places = (0..devices.len()).filter(|n| matches(&devices[*n]));
    match (places.next(), places.next()) {
        (Some(place), None) => Meant::One(place),
        (None, _) => Meant::Nobody,
        _ => Meant::Several,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_gets_no_more_connections_than_have_a_channel() {
        let budget = ResourceBudget {
            channels: 12,
            channels_per_peer: 8,
            ..DeploymentProfile::Server.budget()
        };
        let tunnels = Tunnels::new(budget);
        let [a, b, c] = [1, 2, 3].map(|n| Id::from_bytes([n; 8]));
        let mut open: Vec<_> = (0..6).map_while(|_| tunnels.take(a, 0)).collect();
        assert_eq!(open.len(), 6);
        assert!(tunnels.take(a, 0).is_none(), "two channels stay free");
        // Other devices have their own share, up to the limit of this one.
        open.extend((0..3).map_while(|_| tunnels.take(b, 0)));
        assert_eq!(open.len(), 8, "the last place is for somebody without any");
        open.extend(tunnels.take(c, 0));
        assert_eq!(open.len(), 9);
        let fourth = Id::from_bytes([4; 8]);
        assert!(
            [a, b, c, fourth]
                .iter()
                .all(|id| tunnels.take(*id, 0).is_none())
        );
        open.remove(0);
        assert!(tunnels.take(fourth, 0).is_some_and(|t| t.0 == fourth));
        drop(open);
        assert!(tunnels.running.devices.lock().is_ok_and(|r| r.is_empty()));

        // The device that asks counts a connection as ended before this one does.
        let budget = DeploymentProfile::Server.budget();
        let tunnels = Tunnels::new(budget);
        let more = tunnels.each / 8;
        let asked: Vec<_> = std::iter::from_fn(|| tunnels.take(a, 0)).collect();
        assert!(asked.len() == tunnels.each && tunnels.take(a, more).is_some());
        assert!(asked.len() + more < budget.channels_per_peer);
        drop(asked);

        // Three devices that want everything leave some places for the others.
        let mut all = Vec::new();
        for id in 1..=3 {
            let id = Id::from_bytes([id; 8]);
            all.extend(std::iter::from_fn(|| tunnels.take(id, more)));
        }
        let owner = Id::from_bytes([9; 8]);
        let left = std::iter::from_fn(|| tunnels.take(owner, 0));
        assert!(left.take(2).collect::<Vec<_>>().len() == 2);
    }

    /// Browsers and tools open the next connection as soon as the last one ended.
    #[tokio::test]
    async fn a_connection_waits_for_the_place_of_one_that_is_ending() {
        let tunnels = Tunnels {
            total: 4,
            each: 2,
            running: Arc::default(),
        };
        let a = Id::from_bytes([1; 8]);
        let open: Vec<_> = [tunnels.open(a).await, tunnels.open(a).await].into();
        assert!(open.iter().all(Option::is_some));
        let later = async {
            tokio::time::sleep(PLACE / 20).await;
            drop(open);
        };
        let (next, more, ()) = tokio::join!(tunnels.accept(a), tunnels.open(a), later);
        assert!(next.is_ok() && more.is_some());
        let started = Instant::now();
        assert!(tunnels.accept(a).await.is_err() && started.elapsed() >= PLACE);
    }
}

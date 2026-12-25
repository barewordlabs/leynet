//! One running network, opened from the private folder.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use leynet_host::{
    DeploymentProfile, Error, FileStorage, HostConfig, LeyNet, Peer, ServiceClient, Snapshot,
    identity::Id,
    meeting::Server,
    mesh::{Access, Status},
};

use crate::home::{Home, LoadedIdentity};
use crate::serve::Call;
use crate::transfers::Transfers;
use crate::{Failure, Result};

/// Where a device takes file offers and requests for shared services. The
/// name includes its ID because a service has one serving side per pair.
pub fn control(id: &str) -> String {
    format!("leynet.control.{id}")
}

type Slot = Arc<tokio::sync::Mutex<Option<ServiceClient>>>;

pub struct Node {
    pub transfers: Transfers,
    pub grants: crate::grants::GrantStore,
    pub outgoing: tokio::sync::Semaphore,
    pub arrivals: std::sync::Mutex<HashMap<std::path::PathBuf, tokio::task::AbortHandle>>,
    /// Names of the pipes that wait here or are in use.
    pub pipes: Arc<std::sync::Mutex<BTreeSet<String>>>,
    /// One client per device, because a service has one calling side.
    services: tokio::sync::Mutex<HashMap<Id, Slot>>,
    pub net: LeyNet,
    station: tokio::sync::Mutex<Option<Server>>,
    /// This device created its network, even if no other device joined yet.
    creator: bool,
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
        let settings = home.settings()?;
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
        let grants = crate::grants::GrantStore::open(home)?;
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
        builder = builder
            .namespace("leynet.cli")
            .storage(storage)
            .config(HostConfig {
                stun: settings.stun,
                relay_fallback: settings.backup_relay,
                port_mapping: settings.port_mapping,
                ..HostConfig::default()
            })
            .profile(DeploymentProfile::Server)
            .offline_window(Duration::from_secs(settings.offline_hours * 3600));
        let creator = settings.meeting.is_some();
        if let Some(meeting) = settings.meeting {
            builder = builder.meeting(meeting);
        }
        Ok(Self {
            net: builder.build().await?,
            outgoing: tokio::sync::Semaphore::new(Self::limit(
                DeploymentProfile::Server.budget().channels,
            )),
            services: Default::default(),
            transfers,
            grants,
            arrivals: Default::default(),
            pipes: Default::default(),
            station: tokio::sync::Mutex::new(station),
            creator,
        })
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
        snapshot.owner.or(self.creator.then_some(true))
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        Ok(self.net.snapshot()?)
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
    /// Match a full name, the start of an identifier, or `owner`.
    pub fn find(&self, wanted: &str) -> Result<(Peer, Status)> {
        let mut devices = self.devices()?;
        if wanted == "owner"
            && let Some(peer) = self.net.owner()?
        {
            let status = peer.status()?;
            return Ok((peer, status));
        }
        let mut found: Vec<_> = devices
            .extract_if(.., |d| d.name.eq_ignore_ascii_case(wanted))
            .collect();
        if found.is_empty() && wanted.len() >= 4 {
            found = devices
                .extract_if(.., |d| d.id.starts_with(&wanted.to_ascii_lowercase()))
                .collect();
        }
        match (found.pop(), found.pop()) {
            (Some(status), None) => Ok((self.net.peer(Id::parse(&status.id)?)?, status)),
            (None, _) => Err(Failure::Message(format!(
                "No device is called {wanted}. Run leynet status to list them."
            ))),
            _ => Err(Failure::Message(format!(
                "Several devices match {wanted}. Use an ID from leynet status."
            ))),
        }
    }
    /// Give every device a moment to connect.
    pub async fn settle(&self, limit: Duration) -> Result<()> {
        let end = tokio::time::Instant::now() + limit;
        while self.devices()?.iter().any(|d| !d.online) && tokio::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }
    pub async fn online(&self, peer: &Peer, name: &str) -> Result<()> {
        let end = tokio::time::Instant::now() + Duration::from_secs(20);
        while !peer.status()?.online {
            if tokio::time::Instant::now() >= end {
                return Err(Failure::Message(format!(
                    "{name} is not connected. Check that it is running leynet up."
                )));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }
    /// Put a request to another device. Try again while the path settles.
    pub async fn ask(&self, peer: &Peer, status: &Status, call: &Call) -> Result<u32> {
        let slot = self
            .services
            .lock()
            .await
            .entry(peer.id())
            .or_default()
            .clone();
        let end = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            self.online(peer, &status.name).await?;
            let service = async {
                let mut slot = slot.lock().await;
                if slot.is_none() {
                    *slot = Some(peer.service_client(&control(&status.id)).await?);
                }
                slot.clone().ok_or(Error::State)
            };
            let error = match tokio::time::timeout_at(end, service).await {
                Ok(Ok(service)) => match call.ask(&service).await {
                    Err(e) if e.passing() => e,
                    result => return result,
                },
                Ok(Err(e)) => e.into(),
                Err(_) => Error::ServiceUnavailable.into(),
            };
            if tokio::time::Instant::now() >= end || !error.passing() {
                return Err(match error {
                    Failure::Network(Error::ServiceUnavailable | Error::Unavailable) => {
                        Failure::Message(format!("{} is not running leynet up.", status.name))
                    }
                    other => other,
                });
            }
            slot.lock().await.take();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

pub const ACCESS: Access = Access::Services;

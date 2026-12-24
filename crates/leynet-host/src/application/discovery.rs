//! Opt-in discovery advertises public hints only. The invitation travels separately.
use super::*;

// Discovery handles untrusted advertisements independently of saved roster size.
const MAX_HINTS: usize = 1024;
use crate::{identity::parse_contact_card, network::Network};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NearbyDevice {
    pub name: String,
    pub card: String,
    pub meeting: String,
}
impl NearbyDevice {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty()
            || self.name.len() > 64
            || self.name.chars().any(char::is_control)
        {
            return Err(Error::Configuration);
        }
        parse_contact_card(&self.card)?;
        validate_endpoint(&self.meeting)
    }
}
/// Providers run on a blocking worker and must respect the supplied duration.
/// Results are untrusted until the caller verifies the card and pairs.
pub trait DiscoveryProvider: Send + Sync + 'static {
    fn scan(&self, domain: [u8; 8], duration: Duration) -> Result<Vec<NearbyDevice>>;
}

impl LeyNet {
    pub fn device(&self, name: impl Into<String>) -> Result<NearbyDevice> {
        let state = self.lock()?;
        let group = state
            .host
            .profiles()
            .group()
            .filter(|g| g.owner)
            .ok_or(Error::Denied)?;
        let device = NearbyDevice {
            name: name.into(),
            card: state.host.key_handle()?.contact(),
            meeting: group.meeting.clone(),
        };
        device.validate()?;
        Ok(device)
    }
    fn discovery_context(&self) -> Result<([u8; 8], Network, u64)> {
        let state = self.lock()?;
        if state.carrier.is_some() {
            return Err(Error::Denied);
        }
        if self.runtime.suspended.load(Ordering::Acquire) {
            return Err(Error::State);
        }
        let cfg = state.host.config();
        Ok((
            cfg.app_domain,
            Network(cfg.network.clone()),
            self.runtime.generation(),
        ))
    }
    /// Send a single beacon to the caller-selected IPv4 broadcast or private address.
    pub async fn announce(&self, name: &str, destination: SocketAddr) -> Result<()> {
        let SocketAddr::V4(v4) = destination else {
            return Err(Error::Configuration);
        };
        let ip = v4.ip();
        if v4.port() == 0
            || !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast())
        {
            return Err(Error::Denied);
        }
        let (domain, network, epoch) = self.discovery_context()?;
        let hint = self.device(name)?;
        if !ip.is_loopback()
            && hint
                .meeting
                .parse::<SocketAddr>()
                .is_ok_and(|a| a.ip().is_loopback())
        {
            return Err(Error::Configuration);
        }
        let rt = self.runtime.clone();
        blocking(move || {
            let mut packet = b"LNBH".to_vec();
            packet.extend(domain);
            packet.extend(serde_json::to_vec(&hint).map_err(|_| Error::Packet)?);
            let socket = network.udp(([0, 0, 0, 0], 0).into())?;
            socket.set_broadcast(true)?;
            network.check()?;
            if rt.generation() != epoch {
                return Err(Error::State);
            }
            socket.send_to(&packet, destination)?;
            Ok(())
        })
        .await
    }
    pub fn nearby(&self, bind: SocketAddr) -> Result<Nearby> {
        let (_, network, epoch) = self.discovery_context()?;
        let socket = network.udp(bind)?;
        Ok(Nearby {
            socket,
            network,
            rt: self.runtime.clone(),
            epoch,
        })
    }
    pub async fn discover(
        &self,
        provider: impl DiscoveryProvider,
        duration: Duration,
    ) -> Result<Vec<NearbyDevice>> {
        if duration.is_zero() || duration > Duration::from_secs(30) {
            return Err(Error::Configuration);
        }
        let (domain, _, epoch) = self.discovery_context()?;
        let found = blocking(move || provider.scan(domain, duration)).await?;
        self.validate_discovery(epoch, found)
    }
    /// Capture a generation before an application-provided discovery scan.
    pub fn discovery_generation(&self) -> Result<u64> {
        Ok(self.discovery_context()?.2)
    }
    /// Apply the same freshness, size and public-card rules to native scans.
    pub fn validate_discovery(
        &self,
        epoch: u64,
        found: Vec<NearbyDevice>,
    ) -> Result<Vec<NearbyDevice>> {
        if self.discovery_generation()? != epoch {
            return Err(Error::State);
        }
        if found.len() > MAX_HINTS {
            return Err(Error::Capacity);
        }
        for hint in &found {
            hint.validate()?
        }
        Ok(found)
    }
    /// Match a separately verified full public card before persisting this membership.
    pub async fn pair_verified(&self, code: PairCode, device: &NearbyDevice) -> Result<Peer> {
        device.validate()?;
        if code.parts()?.0 != device.meeting {
            return Err(Error::Denied);
        }
        self.pair_pinned(code, Some(device.card.clone())).await
    }
}

pub struct Nearby {
    socket: std::net::UdpSocket,
    network: Network,
    rt: Arc<Runtime>,
    epoch: u64,
}
impl Nearby {
    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}
impl DiscoveryProvider for Nearby {
    fn scan(&self, domain: [u8; 8], duration: Duration) -> Result<Vec<NearbyDevice>> {
        let mut found = Vec::new();
        let deadline = std::time::Instant::now()
            .checked_add(duration)
            .ok_or(Error::Configuration)?;
        let mut packet = [0; 1025];
        while found.len() < MAX_HINTS {
            self.network.check()?;
            if self.rt.generation() != self.epoch {
                return Err(Error::State);
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            self.socket
                .set_read_timeout(Some(left.min(Duration::from_millis(100))))?;
            match self.socket.recv_from(&mut packet) {
                Ok((len, source))
                    if (13..=1024).contains(&len)
                        && packet.starts_with(b"LNBH")
                        && packet[4..12] == domain =>
                {
                    let std::net::IpAddr::V4(ip) = source.ip() else {
                        continue;
                    };
                    if !(ip.is_loopback() || ip.is_private() || ip.is_link_local()) {
                        continue;
                    }
                    if let Ok(hint) = serde_json::from_slice::<NearbyDevice>(&packet[12..len])
                        && hint.validate().is_ok()
                        && !found.contains(&hint)
                    {
                        found.push(hint)
                    }
                }
                Ok(_) => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::ConnectionReset
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(found)
    }
}

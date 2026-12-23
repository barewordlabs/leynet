//! The private folder that holds this device's key, settings and network.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use leynet_host::{HostConfig, identity::Identity, rendezvous::validate_endpoint};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Failure, Result};

const VERSION: u32 = 1;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub format_version: u32,
    /// Where devices meet. None on a device that joined: the network knows.
    pub meeting: Option<String>,
    /// The owner runs the meeting point itself, on its local network.
    pub lan: bool,
    /// Where to ask for this device's public address. See HostConfig::stun.
    pub stun: Option<String>,
    /// A second meeting point for devices that are already in the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_relay: Option<String>,
    pub offline_hours: u64,
}
impl Settings {
    /// Fails if this pair of relays cannot work together.
    pub fn check_relays(&self, primary: &str) -> Result<()> {
        let config = HostConfig {
            relay_fallback: self.backup_relay.clone(),
            ..HostConfig::default()
        };
        config.validate_meeting(primary).map_err(|_| {
            "Use another host name for the backup relay, such as backup.example.com.".into()
        })
    }
}

pub struct Home(PathBuf);

impl Home {
    pub fn locate(path: Option<PathBuf>) -> Result<Self> {
        if let Some(path) = path {
            return Ok(Self(std::path::absolute(path)?));
        }
        #[cfg(windows)]
        let base = std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("leynet"));
        #[cfg(not(windows))]
        let base = std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".leynet"));
        base.map(Self)
            .ok_or_else(|| "Choose a folder with --home.".into())
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn network(&self) -> PathBuf {
        self.0.join("network")
    }
    #[cfg(unix)]
    pub fn socket(&self) -> PathBuf {
        self.0.join("control.sock")
    }
    pub fn exists(&self) -> bool {
        self.0.join("settings.json").exists()
    }

    fn prepare(&self) -> Result<()> {
        let mut options = fs::DirBuilder::new();
        options.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut options, 0o700);
        options.create(&self.0)?;
        self.check()
    }
    /// Others on this computer must not be able to read the key.
    pub fn check(&self) -> Result<()> {
        let meta = self.0.symlink_metadata()?;
        if !meta.is_dir() {
            return Err(Failure::Message(format!(
                "{} is not a folder.",
                self.0.display()
            )));
        }
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
            return Err(Failure::Message(format!(
                "Other users can open {0}. Run: chmod 700 {0}",
                self.0.display()
            )));
        }
        Ok(())
    }
    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(self.0.join(name))?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }

    fn initialize(&self, settings: &Settings) -> Result<()> {
        let config = HostConfig {
            stun: settings.stun.clone(),
            ..HostConfig::default()
        };
        config
            .validate()
            .map_err(|_| Failure::from("Use HOST:PORT for the STUN server."))?;
        if let Some(primary) = &settings.meeting {
            settings.check_relays(primary)?;
        }
        self.prepare()?;
        if self.exists() {
            return Err(Failure::Message(format!(
                "This device already has a network in {}. Choose another folder with --home.",
                self.0.display()
            )));
        }
        // An earlier attempt may have stopped after writing the key.
        if self.key()?.is_none() {
            let key = Identity::generate()?.storage_key();
            self.write("identity.key", key.as_slice())?;
        }
        self.write("settings.json", &serde_json::to_vec_pretty(settings)?)
    }
    pub fn create(
        &self,
        meeting: Option<String>,
        lan: Option<SocketAddr>,
        stun: Option<String>,
        backup_relay: Option<String>,
        offline_hours: u64,
    ) -> Result<()> {
        if let Some(addr) = lan {
            let local = match addr.ip() {
                IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
                IpAddr::V6(ip) => ip.is_loopback(),
            };
            if !local || addr.port() == 0 {
                return Err(
                    "Use this device's private address and a port, such as 192.168.1.20:48774."
                        .into(),
                );
            }
        }
        let endpoint = lan.map(|a| a.to_string()).or(meeting);
        if let Some(endpoint) = &endpoint {
            validate_endpoint(endpoint).map_err(|_| {
                Failure::from("Use a host name for the meeting point, such as meet.example.com.")
            })?;
        }
        self.initialize(&Settings {
            format_version: VERSION,
            meeting: endpoint,
            lan: lan.is_some(),
            stun,
            backup_relay,
            offline_hours,
        })
    }
    pub fn create_member(&self, stun: Option<String>, backup_relay: Option<String>) -> Result<()> {
        self.initialize(&Settings {
            format_version: VERSION,
            meeting: None,
            lan: false,
            stun,
            backup_relay,
            offline_hours: 24,
        })
    }

    pub fn save(&self, settings: &Settings) -> Result<()> {
        replace(
            &self.0.join("settings.json"),
            &serde_json::to_vec_pretty(settings)?,
        )
    }

    pub fn settings(&self) -> Result<Settings> {
        let data = match fs::read(self.0.join("settings.json")) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(
                    "This device has no network yet. Run leynet create or leynet join.".into(),
                );
            }
            other => other?,
        };
        let settings: Settings = serde_json::from_slice(&data)?;
        if settings.format_version != VERSION {
            return Err("A newer version of leynet wrote these settings.".into());
        }
        Ok(settings)
    }
    fn key(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let file = match fs::File::open(self.0.join("identity.key")) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        let mut data = Zeroizing::new(Vec::with_capacity(33));
        file.take(33).read_to_end(&mut data)?;
        let key = <[u8; 32]>::try_from(data.as_slice())
            .map_err(|_| Failure::from("The saved device key is damaged."))?;
        Ok(Some(Zeroizing::new(key)))
    }
    pub fn identity(&self) -> Result<Identity> {
        self.check()?;
        let key = self
            .key()?
            .ok_or_else(|| Failure::from("The device key is missing."))?;
        Ok(Identity::from_secret(*key)?)
    }
}

/// Replace a private file whole, so that a crash leaves the old or new one.
pub fn replace(path: &Path, data: &[u8]) -> Result<()> {
    let next = path.with_extension("next");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&next)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&next, path)?;
    #[cfg(unix)]
    if let Some(folder) = path.parent() {
        fs::File::open(folder)?.sync_all()?;
    }
    Ok(())
}

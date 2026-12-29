//! The private folder that holds this device's key, settings and network.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use leynet_host::pass::MeetingPass;
use leynet_host::{
    HostConfig, LocalIpProvider, RouteTableIpProvider, config::PortPlan, identity::Identity,
    rendezvous::validate_endpoint,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::keyfile;
use crate::{Failure, Result};

const VERSION: u32 = 1;
/// Maximum allowed `offline_hours` persisted in `settings.json` (7 days, matching the CLI).
pub const MAX_OFFLINE_HOURS: u64 = 168;

pub struct LoadedIdentity {
    pub identity: Identity,
    pub wrapped: bool,
}

pub fn validate_profile(name: &str) -> Result<()> {
    let valid = (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !name.eq_ignore_ascii_case("default")
        && !name.eq_ignore_ascii_case("profiles");
    if !valid {
        return Err(
            "Use 1 to 32 ASCII letters, digits, - or _ for a profile name (not 'default' or 'profiles')."
                .into(),
        );
    }
    Ok(())
}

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
    /// For a meeting point that does not serve everybody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meeting_pass: Option<MeetingPass>,
    /// Probe the LAN gateway via PCP, NAT-PMP, or UPnP-IGD for a direct UDP port mapping.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub port_mapping: bool,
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

/// Reads a pass for the meeting point.
pub fn read_pass(file: &Path) -> Result<MeetingPass> {
    let mut text = Zeroizing::new(String::new());
    fs::File::open(file)
        .and_then(|f| f.take(1024).read_to_string(&mut text))
        .map_err(|e| Failure::Message(format!("Could not read {}: {e}", file.display())))?;
    text.parse().map_err(|_| {
        Failure::Message(format!(
            "{} does not hold a pass. Ask the operator of the meeting point for one.",
            file.display()
        ))
    })
}

pub struct Home {
    path: PathBuf,
    profile: Option<String>,
    explicit_home: bool,
}

/// An empty file that marks a folder with a device's key, so that folder sync
/// stays away from it wherever it is. Nothing that comes from another device can
/// have such a name, because hidden names are refused everywhere.
pub const MARK: &str = ".leynet-home";

/// The LeyNet folder that this program works with, with all its profiles.
static BASE: OnceLock<PathBuf> = OnceLock::new();

/// LeyNet's own folders on this computer: the one in use, and the usual one
/// even if it does not exist yet. Folder sync has to stay away from the keys in
/// them.
pub fn own_folders() -> Vec<PathBuf> {
    let usual = Home::base_dir(None).ok();
    BASE.get().cloned().into_iter().chain(usual).collect()
}

fn create_private_dir(dir: &Path) -> Result<()> {
    let existed = dir.exists();
    let mut options = fs::DirBuilder::new();
    options.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut options, 0o700);
    options.create(dir)?;
    #[cfg(windows)]
    if !existed {
        crate::windows::restrict(dir)?;
    }
    let _ = existed;
    Ok(())
}

/// Replaces a `~` that the shell left alone. Most shells only expand it at the
/// start of a word, not in `--sync notes=~/Notes`, and some on Windows never do.
/// Otherwise a folder with the name `~` would appear in the current one.
pub fn from_home(path: PathBuf) -> std::result::Result<PathBuf, String> {
    let Ok(rest) = path.strip_prefix("~") else {
        return Ok(path);
    };
    let home = std::env::home_dir().filter(|home| home.is_absolute());
    let home = home.ok_or("your home folder is not known, so use the full path")?;
    Ok(home.join(rest))
}

impl Home {
    pub fn base_dir(path: Option<PathBuf>) -> Result<PathBuf> {
        if let Some(path) = path {
            return Ok(std::path::absolute(path)?);
        }
        #[cfg(windows)]
        let base = std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("leynet"));
        #[cfg(not(windows))]
        let base = std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".leynet"));
        base.ok_or_else(|| "Choose a folder with --home.".into())
    }
    #[cfg(test)]
    pub fn locate(path: Option<PathBuf>) -> Result<Self> {
        Self::locate_profile(path, None)
    }
    pub fn locate_profile(home: Option<PathBuf>, profile: Option<String>) -> Result<Self> {
        let explicit_home = home.is_some();
        let base = Self::base_dir(home)?;
        let _ = BASE.set(base.clone());
        match profile {
            None => Ok(Self {
                path: base,
                profile: None,
                explicit_home,
            }),
            Some(name) => {
                validate_profile(&name)?;
                Ok(Self {
                    path: base.join("profiles").join(&name),
                    profile: Some(name),
                    explicit_home,
                })
            }
        }
    }
    pub fn list_profiles(base: &Path) -> Result<Vec<(String, Self)>> {
        let mut found = Vec::new();
        let default = Self {
            path: base.to_path_buf(),
            profile: None,
            explicit_home: false,
        };
        if default.exists() {
            found.push(("default".into(), default));
        }
        let dir = base.join("profiles");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(found),
            Err(e) => return Err(e.into()),
        };
        let mut named = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if validate_profile(&name).is_err() {
                continue;
            }
            let home = Self {
                path: entry.path(),
                profile: Some(name.clone()),
                explicit_home: false,
            };
            if home.exists() {
                named.push((name, home));
            }
        }
        named.sort_by(|a, b| a.0.cmp(&b.0));
        found.extend(named);
        Ok(found)
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn profile_name(&self) -> Option<&str> {
        self.profile.as_deref()
    }
    pub fn has_explicit_home(&self) -> bool {
        self.explicit_home
    }
    pub fn network(&self) -> PathBuf {
        self.path.join("network")
    }
    #[cfg(unix)]
    pub fn socket(&self) -> PathBuf {
        self.path.join("control.sock")
    }
    /// A Unix socket address has a much smaller byte limit than a file path.
    /// Keep the socket in the checked home. Only the bind/connect operation
    /// needs a short, private spelling of its parent directory.
    #[cfg(unix)]
    pub fn socket_address(&self) -> Result<(PathBuf, Option<tempfile::TempDir>)> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::os::unix::net::SocketAddr;

        let path = self.socket();
        if SocketAddr::from_pathname(&path).is_ok() {
            return Ok((path, None));
        }
        self.check()?;
        let alias = tempfile::Builder::new()
            .prefix("leynet-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")?;
        let parent = alias.path().join("home");
        symlink(self.path.canonicalize()?, &parent)?;
        let address = parent.join("control.sock");
        SocketAddr::from_pathname(&address)?;
        Ok((address, Some(alias)))
    }
    #[cfg(not(unix))]
    pub fn control(&self) -> PathBuf {
        self.path.join("control.json")
    }
    pub fn exists(&self) -> bool {
        self.path.join("settings.json").exists()
    }
    pub fn is_protected(&self) -> bool {
        self.path.join("identity.enc").exists()
    }
    pub fn key_state(&self) -> Result<&'static str> {
        let enc = self.path.join("identity.enc");
        let raw = self.path.join("identity.key");
        match (enc.exists(), raw.exists()) {
            (true, true) => Err(Failure::Message(format!(
                "Both identity.key and identity.enc exist in {}. Remove the unused file.",
                self.path.display()
            ))),
            (true, false) => {
                let blob = self.read_encrypted_blob()?;
                keyfile::validate_header(&blob)?;
                Ok("wrapped")
            }
            (false, true) => Ok("software"),
            (false, false) => Err("The device key is missing.".into()),
        }
    }

    fn prepare(&self) -> Result<()> {
        if self.profile.is_some()
            && let Some(profiles_dir) = self.path.parent()
        {
            if let Some(base) = profiles_dir.parent() {
                create_private_dir(base)?;
            }
            create_private_dir(profiles_dir)?;
        }
        create_private_dir(&self.path)?;
        self.check()
    }
    /// Others on this computer must not be able to read the key.
    pub fn check(&self) -> Result<()> {
        let meta = self.path.symlink_metadata()?;
        if !meta.is_dir() {
            return Err(Failure::Message(format!(
                "{} is not a folder.",
                self.path.display()
            )));
        }
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o077 != 0 {
            return Err(Failure::Message(format!(
                "Other users can open {0}. Run: chmod 700 {0}",
                self.path.display()
            )));
        }
        #[cfg(windows)]
        {
            let _ = crate::windows::directory(&self.path)?;
        }
        Ok(())
    }
    fn mark(&self) -> Result<()> {
        match self.write(MARK, b"") {
            Err(Failure::Io(e)) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
            done => done,
        }
    }
    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(self.path.join(name))?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }

    fn initialize(&self, settings: &Settings, protect: bool) -> Result<Option<LoadedIdentity>> {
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
        if self.exists() {
            return Err(Failure::Message(format!(
                "This device already has a network in {}, or tried to join one. Run leynet leave first, or choose another folder with --home or --profile.",
                self.path.display()
            )));
        }
        let mut loaded = None;
        let enc_exists = self.path.join("identity.enc").exists();
        let raw_exists = self.path.join("identity.key").exists();
        if protect && raw_exists {
            return Err(Failure::Message(format!(
                "An unencrypted identity.key already exists in {}. Run leynet key protect or remove it first.",
                self.path.display()
            )));
        }
        let passphrase = if protect && !enc_exists {
            Some(keyfile::read_passphrase(true)?)
        } else {
            None
        };
        self.prepare()?;
        self.mark()?;
        // An earlier attempt may have stopped after writing the key.
        if !enc_exists && !raw_exists {
            let identity = Identity::generate()?;
            let secret = identity.storage_key();
            if let Some(pass) = passphrase {
                let sealed = keyfile::seal(&secret, &pass)?;
                self.write("identity.enc", &sealed)?;
                loaded = Some(LoadedIdentity {
                    identity,
                    wrapped: true,
                });
            } else {
                self.write("identity.key", secret.as_slice())?;
                loaded = Some(LoadedIdentity {
                    identity,
                    wrapped: false,
                });
            }
        }
        let data = Zeroizing::new(serde_json::to_vec_pretty(settings)?);
        self.write("settings.json", &data)?;
        Ok(loaded)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        meeting: Option<String>,
        meeting_pass: Option<MeetingPass>,
        lan: Option<String>,
        stun: Option<String>,
        backup_relay: Option<String>,
        port_mapping: bool,
        offline_hours: u64,
        protect: bool,
    ) -> Result<String> {
        let resolved_lan = match lan.as_deref() {
            None => None,
            Some("auto") => {
                let ip = RouteTableIpProvider.local_ipv4().ok_or_else(|| {
                    Failure::from(
                        "Could not detect a private IPv4 address. Pass --lan IP:PORT explicitly.",
                    )
                })?;
                Some(SocketAddr::new(
                    IpAddr::V4(ip),
                    PortPlan::default().switch_ws,
                ))
            }
            Some(spec) => {
                let addr = spec
                    .parse::<SocketAddr>()
                    .or_else(|_| {
                        spec.parse::<IpAddr>()
                            .map(|ip| SocketAddr::new(ip, PortPlan::default().switch_ws))
                    })
                    .map_err(|_| {
                        Failure::from(
                            "Use this device's private address and optional port, such as 192.168.1.20:48774.",
                        )
                    })?;
                Some(addr)
            }
        };
        if let Some(addr) = resolved_lan {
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
        let endpoint = resolved_lan.map(|a| a.to_string()).or(meeting);
        if let Some(endpoint) = &endpoint {
            validate_endpoint(endpoint).map_err(|_| {
                Failure::from("Use a host name for the meeting point, such as meet.example.com.")
            })?;
        }
        if offline_hours > MAX_OFFLINE_HOURS {
            return Err(Failure::Message(format!(
                "offline_hours must be at most {MAX_OFFLINE_HOURS}."
            )));
        }
        self.initialize(
            &Settings {
                format_version: VERSION,
                meeting: endpoint.clone(),
                lan: resolved_lan.is_some(),
                stun,
                backup_relay,
                meeting_pass,
                port_mapping,
                offline_hours,
            },
            protect,
        )?;
        Ok(endpoint.unwrap_or_default())
    }
    /// Remove only LeyNet's own files from this home folder, leaving any
    /// unrelated files intact. Call only when no `leynet` process holds the lock.
    pub fn remove_network(&self) -> Result<()> {
        self.check()?;
        let net = self.network();
        match net.symlink_metadata() {
            Ok(meta) if meta.file_type().is_symlink() => {
                fs::remove_file(&net)?;
            }
            Ok(meta) if meta.is_dir() => {
                fs::remove_dir_all(&net)?;
            }
            Ok(_) => {
                fs::remove_file(&net)?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        for name in [
            "settings.json",
            "settings.next",
            "transfers.json",
            "transfers.next",
            "grants.json",
            "grants.next",
            "owner-grants.json",
            "owner-grants.next",
            "identity.key",
            "identity.enc",
            "identity.next",
            "control.sock",
            "control.json",
            MARK,
        ] {
            let path = self.path.join(name);
            if let Err(e) = fs::remove_file(&path)
                && e.kind() != ErrorKind::NotFound
            {
                return Err(e.into());
            }
        }
        Ok(())
    }
    pub fn create_member(
        &self,
        stun: Option<String>,
        backup_relay: Option<String>,
        port_mapping: bool,
        protect: bool,
    ) -> Result<Option<LoadedIdentity>> {
        self.initialize(
            &Settings {
                format_version: VERSION,
                meeting: None,
                lan: false,
                stun,
                backup_relay,
                meeting_pass: None,
                port_mapping,
                offline_hours: 24,
            },
            protect,
        )
    }

    pub fn save(&self, settings: &Settings) -> Result<()> {
        if settings.offline_hours > MAX_OFFLINE_HOURS {
            return Err(Failure::Message(format!(
                "offline_hours must be at most {MAX_OFFLINE_HOURS}."
            )));
        }
        let data = Zeroizing::new(serde_json::to_vec_pretty(settings)?);
        replace(&self.path.join("settings.json"), &data)
    }

    pub fn settings(&self) -> Result<Settings> {
        self.settings_for_update(None)
    }

    /// An explicit offline-window update can repair an out-of-range saved value.
    pub fn settings_for_update(&self, offline_hours: Option<u64>) -> Result<Settings> {
        let path = self.path.join("settings.json");
        let data = match fs::read(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(
                    "This device has no network yet. Run leynet create or leynet join.".into(),
                );
            }
            Err(e) => return Err(Failure::Message(format!("Could not read {path:?}: {e}"))),
            Ok(data) => Zeroizing::new(data),
        };
        let mut settings: Settings = serde_json::from_slice(&data).map_err(|error| {
            Failure::Message(format!(
                "Invalid settings in {path:?} at line {}, column {}. Check the file or restore a backup of this profile's settings.",
                error.line(),
                error.column(),
            ))
        })?;
        if settings.format_version != VERSION {
            return Err("A newer version of leynet wrote these settings.".into());
        }
        if settings.offline_hours > MAX_OFFLINE_HOURS {
            settings.offline_hours = offline_hours
                .filter(|hours| *hours <= MAX_OFFLINE_HOURS)
                .ok_or_else(|| {
                    Failure::Message(format!(
                        "Invalid offline_hours in {path:?}. Run leynet config set --offline-hours N for the same home and profile, with N from 0 to {MAX_OFFLINE_HOURS}."
                    ))
                })?;
        }
        Ok(settings)
    }
    fn raw_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let file = match fs::File::open(self.path.join("identity.key")) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        let mut data = Zeroizing::new(Vec::with_capacity(33));
        file.take(33).read_to_end(&mut data)?;
        let key = <[u8; 32]>::try_from(data.as_slice())
            .map_err(|_| Failure::from("The saved device key is damaged."))?;
        Ok(Some(Zeroizing::new(key)))
    }
    fn read_encrypted_blob(&self) -> Result<Vec<u8>> {
        let file = fs::File::open(self.path.join("identity.enc"))?;
        let mut data = Vec::with_capacity(keyfile::ENCRYPTED_LEN + 1);
        file.take((keyfile::ENCRYPTED_LEN + 1) as u64)
            .read_to_end(&mut data)?;
        Ok(data)
    }
    /// Migrate an unencrypted `identity.key` to a passphrase-encrypted `identity.enc`.
    pub fn protect_key(&self) -> Result<()> {
        self.check()?;
        let _ = self.settings()?;
        if self.path.join("identity.enc").exists() {
            return Err("The device key is already encrypted.".into());
        }
        let secret = self
            .raw_key()?
            .ok_or_else(|| Failure::from("The device key is missing."))?;
        let _ = Identity::from_secret(*secret)?;
        let pass = keyfile::read_passphrase(true)?;
        let sealed = keyfile::seal(&secret, &pass)?;
        replace(&self.path.join("identity.enc"), &sealed)?;
        fs::remove_file(self.path.join("identity.key"))?;
        #[cfg(unix)]
        fs::File::open(&self.path)?.sync_all()?;
        Ok(())
    }
    /// Re-encrypt `identity.enc` under a new passphrase while preserving device identity.
    pub fn rotate_key(&self) -> Result<()> {
        self.check()?;
        let _ = self.settings()?;
        if !self.path.join("identity.enc").exists() {
            return Err(
                "This device key is not encrypted yet. Run `leynet key protect` first.".into(),
            );
        }
        if self.path.join("identity.key").exists() {
            return Err(Failure::Message(format!(
                "Both identity.key and identity.enc exist in {}. Remove the unused file.",
                self.path.display()
            )));
        }
        let blob = self.read_encrypted_blob()?;
        keyfile::validate_header(&blob)?;
        let current = keyfile::read_passphrase(false)?;
        let secret = keyfile::open(&blob, &current)?;
        let _ = Identity::from_secret(*secret)?;
        let replacement = keyfile::read_new_passphrase()?;
        let sealed = keyfile::seal(&secret, &replacement)?;
        replace(&self.path.join("identity.enc"), &sealed)?;
        #[cfg(unix)]
        fs::File::open(&self.path)?.sync_all()?;
        Ok(())
    }
    pub fn identity(&self) -> Result<LoadedIdentity> {
        self.check()?;
        // It may come from a backup without hidden files. This is only a
        // precaution, so a folder that cannot be written still works.
        let _ = self.mark();
        let enc_exists = self.path.join("identity.enc").exists();
        let raw_exists = self.path.join("identity.key").exists();
        if enc_exists && raw_exists {
            return Err(Failure::Message(format!(
                "Both identity.key and identity.enc exist in {}. Remove the unused file.",
                self.path.display()
            )));
        }
        if enc_exists {
            let blob = self.read_encrypted_blob()?;
            keyfile::validate_header(&blob)?;
            let pass = keyfile::read_passphrase(false)?;
            let secret = keyfile::open(&blob, &pass)?;
            return Ok(LoadedIdentity {
                identity: Identity::from_secret(*secret)?,
                wrapped: true,
            });
        }
        let key = self
            .raw_key()?
            .ok_or_else(|| Failure::from("The device key is missing."))?;
        Ok(LoadedIdentity {
            identity: Identity::from_secret(*key)?,
            wrapped: false,
        })
    }
}

/// Replace a private file whole, so that a crash leaves the old or new one.
pub fn replace(path: &Path, data: &[u8]) -> Result<()> {
    replace_with(path, |file| file.write_all(data)).map(drop)
}

/// Like [`replace`], for content that need not be in memory. Returns its length.
pub fn replace_with(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> std::io::Result<()>,
) -> Result<u64> {
    let next = path.with_extension("next");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NOFOLLOW);
    }
    let mut file = options.open(&next)?;
    write(&mut file)?;
    file.sync_all()?;
    let length = file.metadata()?.len();
    drop(file);
    fs::rename(&next, path)?;
    #[cfg(unix)]
    if let Some(folder) = path.parent() {
        fs::File::open(folder)?.sync_all()?;
    }
    Ok(length)
}

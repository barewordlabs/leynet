use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use leynet_core::config::{AddressPlan, PortPlan, app_domain_from_namespace};
use leynet_host::meeting::Limits;
use leynet_host::{DeploymentProfile, HostConfig};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{Failure, Result};

pub const DEFAULT_INVITE_PURPOSE: u8 = 2;

fn offline_window() -> u64 {
    leynet_host::DEFAULT_OFFLINE_WINDOW.as_secs()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub cluster: String,
    pub health: SocketAddr,
    pub run_dir: PathBuf,
    #[serde(default)]
    pub state_file: PathBuf,
    #[cfg(feature = "postgres")]
    #[serde(default, deserialize_with = "present")]
    pub database: Option<Database>,
    #[cfg(feature = "raft")]
    #[serde(default, deserialize_with = "present")]
    pub raft: Option<Raft>,
    pub service: Service,
}

// Explicit null must never silently select an omitted setting's default.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[cfg(feature = "raft")]
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Raft {
    pub id: u64,
    pub peers: Vec<SocketAddr>,
    pub key_file: PathBuf,
}

#[cfg(feature = "postgres")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub name: String,
    pub password_file: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
pub enum Service {
    Owner {
        key_file: PathBuf,
        gateway: Option<SocketAddr>,
        /// Legacy spelling for a single ordered topic.
        #[serde(default)]
        broadcast: Option<String>,
        /// Ordered topics over the fixed service-enabled roster.
        #[serde(default, deserialize_with = "present")]
        topics: Option<Vec<String>>,
        /// Defaults to the meeting point on UDP 3478. Empty means local only.
        stun: Option<String>,
        relay_fallback: Option<String>,
        /// Holds a pass, if the meeting point asks for one.
        #[serde(default)]
        meeting_pass_file: Option<PathBuf>,
        /// How long members keep working after losing this owner. Defaults to
        /// one day. A revoked member that cannot reach the owner keeps access
        /// to other members for up to this long. Zero disables it.
        #[serde(default = "offline_window")]
        offline_window_seconds: u64,
        /// Optional application namespace hashed via `SHA-256(ns)[..8]` into `app_domain`.
        #[serde(default)]
        app_namespace: Option<String>,
        /// Optional opaque `LNR1` rendezvous purpose byte (defaults to `2`).
        #[serde(default)]
        invite_purpose: Option<u8>,
        /// Optional custom virtual subnet & MAC plan (defaults to `10.244.0.0/16`, `fd4c:4559:1::/64`).
        #[serde(default)]
        address_plan: Option<AddressPlan>,
        /// Optional custom UDP/switch port plan (defaults to `48772`/`48774`).
        #[serde(default)]
        port_plan: Option<PortPlan>,
    },
    Relay {
        listen: SocketAddr,
        /// Tell peers their public UDP address here, so that they can connect
        /// directly. They ask port 3478 of the meeting point's host name.
        #[serde(default)]
        stun_listen: Option<SocketAddr>,
        tls: Option<Tls>,
        #[serde(default)]
        limits: Limits,
        /// Public keys in hex. With at least one, this meeting point only connects
        /// devices if one of them has a pass that such a key has signed.
        #[serde(default)]
        pass_keys: Vec<String>,
        /// Whose passes to refuse, in hex.
        #[serde(default)]
        blocked_holders: Vec<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    certificate: PathBuf,
    private_key: PathBuf,
}

impl Service {
    pub fn owner_topics(&self) -> Result<Option<(String, Vec<String>)>> {
        let Service::Owner {
            broadcast,
            topics,
            app_namespace,
            ..
        } = self
        else {
            return Err(Failure::Config);
        };
        let mut names = match (broadcast, topics) {
            (None, None) => return Ok(None),
            (Some(name), None) => vec![name.clone()],
            (None, Some(names)) if (1..=max_topics()).contains(&names.len()) => names.clone(),
            _ => return Err(Failure::Config),
        };
        let namespace = app_namespace
            .as_ref()
            .filter(|ns| (1..=160).contains(&ns.len()) && ns.bytes().all(|b| b.is_ascii_graphic()));
        names.sort_unstable();
        if !names.iter().all(|name| valid_topic_name(name))
            || names.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(Failure::Config);
        }
        Ok(Some((namespace.ok_or(Failure::Config)?.clone(), names)))
    }

    pub fn owner_host_config(&self) -> Result<HostConfig> {
        let Service::Owner {
            stun,
            relay_fallback,
            meeting_pass_file,
            offline_window_seconds,
            app_namespace,
            address_plan,
            port_plan,
            ..
        } = self
        else {
            return Err(Failure::Config);
        };
        let mut cfg = HostConfig {
            offline_window: Duration::from_secs(*offline_window_seconds),
            ..HostConfig::default()
        };
        if let Some(plan) = address_plan {
            cfg.address_plan = plan.clone();
        }
        if let Some(ports) = port_plan {
            cfg.port_plan = *ports;
        }
        if let Some(ns) = app_namespace {
            cfg.app_domain = app_domain_from_namespace(ns);
        }
        cfg.stun = stun.clone();
        cfg.relay_fallback = relay_fallback.clone();
        if let Some(path) = meeting_pass_file {
            let text = private_file(path, 1024)?;
            let text = std::str::from_utf8(&text).map_err(|_| Failure::Config)?;
            cfg.meeting_pass = Some(text.parse().map_err(|_| Failure::Config)?);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn invite_purpose(&self) -> u8 {
        match self {
            Service::Owner { invite_purpose, .. } => {
                invite_purpose.unwrap_or(DEFAULT_INVITE_PURPOSE)
            }
            Service::Relay { .. } => DEFAULT_INVITE_PURPOSE,
        }
    }
}

pub fn max_topics() -> usize {
    DeploymentProfile::Server.budget().channels_per_peer
}

pub fn valid_topic_name(name: &str) -> bool {
    (1..=96).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic())
}

pub fn private_file(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() {
        return Err(Failure::Permissions);
    }
    #[cfg(unix)]
    if meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err(Failure::Permissions);
    }
    let file = File::open(path)?;
    #[cfg(unix)]
    {
        let opened = file.metadata()?;
        if meta.ino() != opened.ino() || meta.dev() != opened.dev() || opened.mode() & 0o077 != 0 {
            return Err(Failure::Permissions);
        }
    }
    #[cfg(windows)]
    crate::windows::private(&file)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max || bytes.is_empty() {
        return Err(Failure::Config);
    }
    Ok(bytes)
}

/// Reloadable TLS certificate resolver enabling zero-downtime `SIGHUP`
/// certificate rotation on active relay listeners without dropping live pairs.
/// A standby reloads it when it takes over.
#[derive(Debug)]
pub struct ReloadableCertResolver {
    certificate: PathBuf,
    private_key: PathBuf,
    active: RwLock<Arc<CertifiedKey>>,
}

impl ReloadableCertResolver {
    fn load_key(certificate: &Path, private_key: &Path) -> Result<Arc<CertifiedKey>> {
        let chain = CertificateDer::pem_file_iter(certificate)
            .map_err(|_| Failure::Tls)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| Failure::Tls)?;
        if chain.is_empty() {
            return Err(Failure::Tls);
        }
        let key = PrivateKeyDer::from_pem_slice(&private_file(private_key, 65536)?)
            .map_err(|_| Failure::Tls)?;
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|_| Failure::Tls)?;
        let certified = CertifiedKey::new(chain, signing_key);
        certified.keys_match().map_err(|_| Failure::Tls)?;
        Ok(Arc::new(certified))
    }

    pub fn reload(&self) -> Result<()> {
        let next = Self::load_key(&self.certificate, &self.private_key)?;
        let mut guard = self.active.write().map_err(|_| Failure::Tls)?;
        *guard = next;
        Ok(())
    }
}

#[cfg(all(test, unix))]
impl ReloadableCertResolver {
    pub fn certificate(&self) -> Vec<u8> {
        self.active.read().unwrap().cert[0].to_vec()
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.active.read().ok().map(|guard| Arc::clone(&guard))
    }
}

impl Tls {
    pub fn build(&self) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>)> {
        let certified = ReloadableCertResolver::load_key(&self.certificate, &self.private_key)?;
        let resolver = Arc::new(ReloadableCertResolver {
            certificate: self.certificate.clone(),
            private_key: self.private_key.clone(),
            active: RwLock::new(certified),
        });
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Failure::Tls)?
            .with_no_client_auth()
            .with_cert_resolver(resolver.clone());
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok((Arc::new(config), resolver))
    }
}

impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        if file.metadata()?.len() > 64 * 1024 {
            return Err(Failure::Config);
        }
        let mut config: Self = serde_json::from_reader(file).map_err(Failure::Parse)?;
        #[cfg(feature = "postgres")]
        let postgres = config.database.is_some();
        #[cfg(not(feature = "postgres"))]
        let postgres = false;
        #[cfg(feature = "postgres")]
        if let Some(db) = &config.database
            && (db.port == 0
                || db.host.is_empty()
                || db.name.is_empty()
                || db.user.is_empty()
                || !config.state_file.as_os_str().is_empty())
        {
            return Err(Failure::Config);
        }
        #[cfg(feature = "raft")]
        if let Some(r) = &config.raft
            && (postgres
                || !matches!(r.peers.len(), 3 | 5)
                || !(1..=u64::from(u32::MAX)).contains(&r.id)
                || !r.key_file.is_absolute()
                || r.peers.iter().enumerate().any(|(i, p)| {
                    p.port() == 0
                        || p.ip().is_unspecified()
                        || p.ip().is_multicast()
                        || r.peers[..i].contains(p)
                }))
        {
            return Err(Failure::Config);
        }
        if !postgres {
            if config.state_file.as_os_str().is_empty() {
                config.state_file = std::path::absolute(path)?.with_extension("sac");
            }
            if !config.state_file.is_absolute() || config.state_file == path {
                return Err(Failure::Config);
            }
        }
        if !config.health.ip().is_loopback()
            || config.health.port() == 0
            || !config.run_dir.is_absolute()
            || !(1..=63).contains(&config.cluster.len())
            || config.cluster.starts_with('-')
            || !config
                .cluster
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Failure::Config);
        }
        match &config.service {
            Service::Owner { .. } => {
                config.service.owner_topics()?;
                config.service.owner_host_config()?;
            }
            Service::Relay {
                listen,
                tls,
                stun_listen,
                ..
            } => {
                if stun_listen.is_some_and(|a| a.port() == 0) {
                    return Err(Failure::Config);
                }
                if listen.port() == 0 || (!listen.ip().is_loopback() && tls.is_none()) {
                    return Err(Failure::Tls);
                }
            }
        }
        Ok(config)
    }

    /// Raft replicates the whole vault in one message, so it holds a smaller roster.
    pub fn vault_bytes(&self) -> usize {
        #[cfg(feature = "raft")]
        if self.raft.is_some() {
            return leynet_host::STORE_BYTES;
        }
        leynet_host::RESIDENT_BYTES
    }

    pub fn role(&self) -> &'static str {
        match self.service {
            Service::Owner { .. } => "owner",
            Service::Relay { .. } => "relay",
        }
    }

    pub fn socket(&self) -> Result<PathBuf> {
        let meta = self.run_dir.symlink_metadata()?;
        if !meta.is_dir() {
            return Err(Failure::Permissions);
        }
        #[cfg(unix)]
        if meta.mode() & 0o077 != 0 {
            return Err(Failure::Permissions);
        }
        #[cfg(unix)]
        {
            let path = self.run_dir.join("control.sock");
            // The OS limit applies to the encoded path including the filename.
            std::os::unix::net::SocketAddr::from_pathname(&path)?;
            Ok(path)
        }
        #[cfg(not(unix))]
        {
            Ok(self.run_dir.join("control.json"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn topic_configuration_accepts_legacy_and_unordered_names() {
        let mut value = json!({
            "role": "owner",
            "key_file": "owner.key",
            "app_namespace": "example.workspace",
            "broadcast": "changes"
        });
        let read = |value: &serde_json::Value| {
            serde_json::from_value::<Service>(value.clone())
                .unwrap()
                .owner_topics()
        };
        assert_eq!(
            read(&value).unwrap(),
            Some(("example.workspace".into(), vec!["changes".into()]))
        );
        value["topics"] = json!(["events", "changes"]);
        assert!(matches!(read(&value), Err(Failure::Config)));
        value.as_object_mut().unwrap().remove("broadcast");
        assert_eq!(
            read(&value).unwrap(),
            Some((
                "example.workspace".into(),
                vec!["changes".into(), "events".into()]
            ))
        );
        for invalid in [
            json!([]),
            json!(["changes", "changes"]),
            json!(["contains space"]),
            json!(["a".repeat(97)]),
        ] {
            value["topics"] = invalid;
            assert!(matches!(read(&value), Err(Failure::Config)));
        }
        value["topics"] = json!(["changes"]);
        value["app_namespace"] = serde_json::Value::Null;
        assert!(matches!(read(&value), Err(Failure::Config)));
        value["topics"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Service>(value).is_err());
    }
}

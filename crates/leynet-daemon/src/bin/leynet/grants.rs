//! Scoped, time-limited guest invitations (`--ttl`, `--only`, `leynet grants`).

use std::collections::BTreeSet;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use leynet_host::{Error, LeyNet, Peer, PendingApproval, Request, ServiceClient, identity::Id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::home::Home;
use crate::node::Node;
use crate::{Failure, Result};

const FORMAT_VERSION: u32 = 1;
const MAX_GRANTS: usize = 1_024;
const MAX_SCOPES_PER_GRANT: usize = 64;
const MAX_NAME_LEN: usize = 256;
const MAX_FILE_BYTES: u64 = 4 << 20;
/// Part of a policy that fits in one reply message.
const POLICY_PART: usize = 60 * 1024;
const MAX_POLICY_REQUEST_BYTES: usize = 256;
const MIN_TTL_SECS: u64 = 5;
const MAX_TTL_SECS: u64 = 30 * 24 * 3_600;
const ENFORCE_INTERVAL: Duration = Duration::from_millis(500);
const SYNC_INTERVAL: Duration = Duration::from_millis(1_000);
const SYNC_MAX_BACKOFF: Duration = Duration::from_secs(30);
const SYNC_TIMEOUT: Duration = Duration::from_secs(5);

/// One persisted guest grant restricting a device's allowed services and/or lifetime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub peer_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_services: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub created_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFile {
    format_version: u32,
    grants: Vec<Grant>,
}

/// Minimal owner-authoritative grant entry distributed to non-owner members
/// over the owner-authenticated Noise KK RPC channel (no human display names).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantPolicyEntry {
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_services: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantPolicyFile {
    format_version: u32,
    grants: Vec<GrantPolicyEntry>,
}

impl GrantPolicyFile {
    /// The same bytes for the same policy, on the owner and on every member.
    fn encode(mut grants: Vec<GrantPolicyEntry>) -> Result<Vec<u8>> {
        grants.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
        Ok(serde_json::to_vec(&Self {
            format_version: FORMAT_VERSION,
            grants,
        })?)
    }
}

/// A member's question to the owner.
#[derive(Default, Serialize, Deserialize)]
struct PolicyRequest {
    /// SHA-256 of the policy the member has. The owner sends nothing if it is
    /// still current.
    #[serde(default)]
    have: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl FileStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

struct StoreState {
    grants: Vec<Grant>,
    stamp: Option<FileStamp>,
    synced: Vec<GrantPolicyEntry>,
    synced_stamp: Option<FileStamp>,
}

/// Thread-safe persistent store for guest grants under `<home>/grants.json`
/// and owner-authoritative synced grants under `<home>/owner-grants.json`.
pub struct GrantStore {
    path: PathBuf,
    synced_path: PathBuf,
    state: Mutex<StoreState>,
}

/// What an invitation lets its guest do.
#[derive(Clone, Debug, Default)]
pub struct Limits {
    only: Vec<String>,
    ttl: Option<Duration>,
}

impl Limits {
    /// Check everything that could refuse a grant, so that nothing is left to
    /// refuse once a guest has the code.
    pub fn new(only: &[String], ttl: Option<&str>) -> Result<Self> {
        let only: BTreeSet<_> = only
            .iter()
            .map(|scope| validate_scope(scope))
            .collect::<Result<_>>()?;
        if only.len() > MAX_SCOPES_PER_GRANT {
            return Err(Failure::Message(format!(
                "A guest grant can have at most {MAX_SCOPES_PER_GRANT} scopes."
            )));
        }
        Ok(Self {
            only: only.into_iter().collect(),
            ttl: ttl.map(parse_ttl).transpose()?,
        })
    }

    pub fn only(&self) -> &[String] {
        &self.only
    }

    fn unlimited(&self) -> bool {
        self.only.is_empty() && self.ttl.is_none()
    }
}

/// Approve a guest and return it with its name.
///
/// Approval makes the device a member even if the caller stops waiting. Its
/// limits are therefore saved first. Whatever happens next, a guest never has
/// more access than its invitation gave.
pub async fn admit(
    node: &Node,
    pending: PendingApproval,
    name: Option<String>,
    limits: Limits,
) -> Result<(Peer, String)> {
    let id = pending.enrollment().peer;
    let member = || -> Result<bool> {
        let wanted = id.text();
        Ok(node.snapshot()?.peers.iter().any(|p| p.id == wanted))
    };
    let known = member()?;
    let before = node.grants.find(id)?;
    let limited = !limits.unlimited();
    if limited {
        let label = name.clone().unwrap_or_else(|| id.text());
        node.grants.record(id, &label, limits.only, limits.ttl)?;
    } else if !known {
        // Left over from an approval that was interrupted.
        node.grants.remove(id)?;
    }
    let peer = match pending.approve().await {
        // The device is saved. It confirms the next time it connects.
        Err(Error::DeliveryUncertain) => node.net.peer(id)?,
        Err(e) => {
            if known || !member()? {
                node.grants.restore(id, before)?;
            }
            return Err(e.into());
        }
        Ok(peer) => peer,
    };
    let name = match name {
        Some(name) => {
            node.net
                .set_member(id, name.as_str(), crate::node::ACCESS)
                .await?;
            name
        }
        None => {
            let name = peer.status()?.name;
            if limited {
                node.grants.rename(id, &name)?;
            }
            name
        }
    };
    Ok((peer, name))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn sanitize_display(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
        .take(64)
        .collect()
}

/// Parse a concise guest TTL such as `30m`, `4h`, `1h30m`, `2d12h`, or `7d`.
///
/// Bounds: minimum `5s`, maximum `30d`.
pub fn parse_ttl(spec: &str) -> Result<Duration> {
    if spec.is_empty() {
        return Err(
            "TTL must not be empty. Use a duration between 5s and 30d (e.g. 30m, 4h, 1h30m, 7d)."
                .into(),
        );
    }
    if spec.starts_with('-') || spec.starts_with('+') {
        return Err(
            "TTL must be a positive duration between 5s and 30d (e.g. 30m, 4h, 1h30m, 7d).".into(),
        );
    }

    let bytes = spec.as_bytes();
    let mut index = 0usize;
    let mut total: u64 = 0;
    let mut seen_units: u8 = 0;

    while index < bytes.len() {
        let start = index;
        let mut value: u64 = 0;
        while let Some(&b) = bytes.get(index)
            && b.is_ascii_digit()
        {
            let digit = u64::from(b - b'0');
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or("TTL duration is too large. Maximum allowed TTL is 30d.")?;
            index += 1;
        }
        if index == start {
            return Err(
                "Invalid TTL format. Use durations like 30s, 15m, 4h, 1h30m, or 7d (between 5s and 30d)."
                    .into(),
            );
        }
        let Some(&unit) = bytes.get(index) else {
            return Err(
                "TTL requires a unit (s, m, h, or d), for example: 30m, 4h, 1h30m, or 7d.".into(),
            );
        };
        index += 1;

        let (factor, bit) = match unit {
            b's' => (1u64, 1u8 << 0),
            b'm' => (60u64, 1u8 << 1),
            b'h' => (3_600u64, 1u8 << 2),
            b'd' => (86_400u64, 1u8 << 3),
            _ => {
                return Err(
                    "Unknown TTL unit. Use s (seconds), m (minutes), h (hours), or d (days)."
                        .into(),
                );
            }
        };
        if seen_units & bit != 0 {
            return Err(
                "TTL contains a duplicate unit. Use each of d, h, m, s at most once (e.g. 1h30m)."
                    .into(),
            );
        }
        seen_units |= bit;

        let part = value
            .checked_mul(factor)
            .ok_or("TTL duration is too large. Maximum allowed TTL is 30d.")?;
        total = total
            .checked_add(part)
            .ok_or("TTL duration is too large. Maximum allowed TTL is 30d.")?;
    }

    if total == 0 {
        return Err("TTL must be greater than zero (between 5s and 30d).".into());
    }
    if total < MIN_TTL_SECS {
        return Err("TTL must be at least 5s (minimum 5s, maximum 30d).".into());
    }
    if total > MAX_TTL_SECS {
        return Err("TTL must not exceed 30d (minimum 5s, maximum 30d).".into());
    }
    Ok(Duration::from_secs(total))
}

/// Validate a guest capability scope: a shared service name, `files`, `proxy`,
/// `pipe`, `sync:<name>`, or `pipe:<name>`.
pub fn validate_scope(scope: &str) -> Result<String> {
    if scope.is_empty() {
        return Err(
            "Scope must not be empty. Use a service name, files, proxy, pipe, sync:NAME, or pipe:NAME."
                .into(),
        );
    }
    if let Some((prefix, target)) = scope.split_once(':') {
        if !matches!(prefix, "sync" | "pipe") {
            return Err(Failure::Message(format!(
                "Invalid scope prefix '{}'. Use sync:NAME or pipe:NAME.",
                sanitize_display(prefix)
            )));
        }
        if !is_valid_name(target) {
            return Err(Failure::Message(format!(
                "Invalid scope target in '{}'. Use 1 to 32 lowercase ASCII letters, digits, or '-'.",
                sanitize_display(scope)
            )));
        }
        return Ok(scope.to_owned());
    }
    if !is_valid_name(scope) {
        return Err(Failure::Message(format!(
            "Invalid scope '{}'. Use 1 to 32 lowercase ASCII letters, digits, or '-', or sync:NAME / pipe:NAME.",
            sanitize_display(scope)
        )));
    }
    Ok(scope.to_owned())
}

fn current_stamp(path: &Path) -> Result<Option<FileStamp>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("Guest grants path must be a regular file.".into());
            }
            Ok(Some(FileStamp::from_metadata(&meta)))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn validate_file(file: &GrantFile) -> Result<()> {
    if file.format_version != FORMAT_VERSION {
        return Err("Unsupported version of the guest grants file.".into());
    }
    if file.grants.len() > MAX_GRANTS {
        return Err(Failure::Message(format!(
            "Guest grants file exceeds the maximum of {MAX_GRANTS} grants."
        )));
    }
    let mut seen_peers = BTreeSet::new();
    for grant in &file.grants {
        let id = Id::parse(&grant.peer_id)
            .map_err(|_| Failure::from("Guest grants file contains an invalid peer ID."))?;
        if id.text() != grant.peer_id {
            return Err("Guest grants file contains a non-canonical peer ID.".into());
        }
        if !seen_peers.insert(grant.peer_id.as_str()) {
            return Err("Guest grants file contains duplicate peer entries.".into());
        }
        if grant.name.len() > MAX_NAME_LEN {
            return Err("Guest grants file contains an overly long device name.".into());
        }
        if let Some(scopes) = &grant.allowed_services {
            if scopes.len() > MAX_SCOPES_PER_GRANT {
                return Err(Failure::Message(format!(
                    "A guest grant exceeds the maximum of {MAX_SCOPES_PER_GRANT} scopes."
                )));
            }
            for scope in scopes {
                validate_scope(scope)?;
            }
        }
    }
    Ok(())
}

fn load_from_disk(path: &Path) -> Result<(Vec<Grant>, Option<FileStamp>)> {
    if current_stamp(path)?.is_none() {
        return Ok((Vec::new(), None));
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), None)),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err("Guest grants path must be a regular file.".into());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err("Guest grants file exceeds the maximum allowed size.".into());
    }
    let stamp = FileStamp::from_metadata(&meta);
    let mut data = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err("Guest grants file exceeds the maximum allowed size.".into());
    }
    let parsed: GrantFile = serde_json::from_slice(&data)
        .map_err(|_| Failure::from("The guest grants file is corrupted or malformed."))?;
    validate_file(&parsed)?;
    Ok((parsed.grants, Some(stamp)))
}

fn validate_policy_file(file: &GrantPolicyFile) -> Result<()> {
    if file.format_version != FORMAT_VERSION {
        return Err("Unsupported version of the synced owner grants policy.".into());
    }
    if file.grants.len() > MAX_GRANTS {
        return Err(Failure::Message(format!(
            "Synced owner grants exceed the maximum of {MAX_GRANTS} grants."
        )));
    }
    let mut seen_peers = BTreeSet::new();
    for grant in &file.grants {
        let id = Id::parse(&grant.peer_id)
            .map_err(|_| Failure::from("Synced owner grants contain an invalid peer ID."))?;
        if id.text() != grant.peer_id {
            return Err("Synced owner grants contain a non-canonical peer ID.".into());
        }
        if !seen_peers.insert(grant.peer_id.as_str()) {
            return Err("Synced owner grants contain duplicate peer entries.".into());
        }
        if let Some(scopes) = &grant.allowed_services {
            if scopes.len() > MAX_SCOPES_PER_GRANT {
                return Err(Failure::Message(format!(
                    "A synced owner grant exceeds the maximum of {MAX_SCOPES_PER_GRANT} scopes."
                )));
            }
            for scope in scopes {
                validate_scope(scope)?;
            }
        }
    }
    Ok(())
}

fn load_policy_from_disk(path: &Path) -> Result<(Vec<GrantPolicyEntry>, Option<FileStamp>)> {
    if current_stamp(path)?.is_none() {
        return Ok((Vec::new(), None));
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), None)),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err("Synced owner grants path must be a regular file.".into());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err("Synced owner grants file exceeds the maximum allowed size.".into());
    }
    let stamp = FileStamp::from_metadata(&meta);
    let mut data = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err("Synced owner grants file exceeds the maximum allowed size.".into());
    }
    let parsed: GrantPolicyFile = serde_json::from_slice(&data)
        .map_err(|_| Failure::from("The synced owner grants file is corrupted or malformed."))?;
    validate_policy_file(&parsed)?;
    Ok((parsed.grants, Some(stamp)))
}

fn grants_service_name(owner_id: &str) -> String {
    format!("leynet.grants.v1.{owner_id}")
}

fn scope_matches(scopes: &[String], capability: &str) -> bool {
    if scopes.iter().any(|s| s == capability) {
        return true;
    }
    if let Some(pipe_name) = capability.strip_prefix("pipe:")
        && is_valid_name(pipe_name)
        && scopes.iter().any(|s| s == "pipe")
    {
        return true;
    }
    false
}

fn enforce_restriction(
    allowed_services: Option<&[String]>,
    expires_at: Option<u64>,
    capability: &str,
    now: u64,
) -> Result<()> {
    if expires_at.is_some_and(|exp| now >= exp) {
        return Err("That device's guest grant has expired.".into());
    }
    if let Some(scopes) = allowed_services
        && !scope_matches(scopes, capability)
    {
        return Err(Failure::Message(format!(
            "That device's guest grant does not permit '{}'.",
            sanitize_display(capability)
        )));
    }
    Ok(())
}

fn format_remaining(expires_at: Option<u64>, now: u64) -> String {
    let Some(exp) = expires_at else {
        return "never".to_owned();
    };
    if now >= exp {
        return "expired".to_owned();
    }
    let rem = exp - now;
    let days = rem / 86_400;
    let hours = (rem % 86_400) / 3_600;
    let mins = (rem % 3_600) / 60;
    let secs = rem % 60;
    if days > 0 {
        if hours > 0 {
            format!("in {days}d {hours}h")
        } else {
            format!("in {days}d")
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("in {hours}h {mins}m")
        } else {
            format!("in {hours}h")
        }
    } else if mins > 0 {
        if secs > 0 {
            format!("in {mins}m {secs}s")
        } else {
            format!("in {mins}m")
        }
    } else {
        format!("in {secs}s")
    }
}

impl GrantStore {
    pub fn open(home: &Home) -> Result<Self> {
        Self::open_path(home.path())
    }

    pub fn open_path(dir: &Path) -> Result<Self> {
        let path = dir.join("grants.json");
        let synced_path = dir.join("owner-grants.json");
        let (grants, stamp) = load_from_disk(&path)?;
        let (synced, synced_stamp) = load_policy_from_disk(&synced_path)?;
        Ok(Self {
            path,
            synced_path,
            state: Mutex::new(StoreState {
                grants,
                stamp,
                synced,
                synced_stamp,
            }),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, StoreState>> {
        self.state.lock().map_err(|_| Error::State.into())
    }

    fn reload_locked(&self, state: &mut StoreState) -> Result<()> {
        let stamp = current_stamp(&self.path)?;
        if stamp != state.stamp {
            let (grants, loaded_stamp) = load_from_disk(&self.path)?;
            state.grants = grants;
            state.stamp = loaded_stamp;
        }
        let synced_stamp = current_stamp(&self.synced_path)?;
        if synced_stamp != state.synced_stamp {
            let (synced, loaded_synced) = load_policy_from_disk(&self.synced_path)?;
            state.synced = synced;
            state.synced_stamp = loaded_synced;
        }
        Ok(())
    }

    pub fn replace_synced(&self, mut next: Vec<GrantPolicyEntry>) -> Result<()> {
        next.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
        let file = GrantPolicyFile {
            format_version: FORMAT_VERSION,
            grants: next,
        };
        validate_policy_file(&file)?;
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        if state.synced == file.grants && state.synced_stamp.is_some() {
            return Ok(());
        }
        let data = serde_json::to_vec_pretty(&file)?;
        crate::home::replace(&self.synced_path, &data)?;
        let stamp = current_stamp(&self.synced_path)?;
        state.synced = file.grants;
        state.synced_stamp = stamp;
        Ok(())
    }

    pub fn synced_list(&self) -> Result<Vec<GrantPolicyEntry>> {
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        Ok(state.synced.clone())
    }

    fn policy_snapshot(&self) -> Result<Vec<u8>> {
        let grants = self
            .list()?
            .into_iter()
            .map(|g| GrantPolicyEntry {
                peer_id: g.peer_id,
                allowed_services: g.allowed_services,
                expires_at: g.expires_at,
            })
            .collect();
        GrantPolicyFile::encode(grants)
    }

    fn persist_locked(&self, state: &mut StoreState, mut next: Vec<Grant>) -> Result<()> {
        next.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.peer_id.cmp(&b.peer_id)));
        let file = GrantFile {
            format_version: FORMAT_VERSION,
            grants: next,
        };
        validate_file(&file)?;
        let data = serde_json::to_vec_pretty(&file)?;
        crate::home::replace(&self.path, &data)?;
        let stamp = current_stamp(&self.path)?;
        state.grants = file.grants;
        state.stamp = stamp;
        Ok(())
    }

    pub fn record(
        &self,
        peer: Id,
        name: &str,
        only: Vec<String>,
        ttl: Option<Duration>,
    ) -> Result<Grant> {
        self.record_at(peer, name, only, ttl, now_secs())
    }

    fn record_at(
        &self,
        peer: Id,
        name: &str,
        only: Vec<String>,
        ttl: Option<Duration>,
        now: u64,
    ) -> Result<Grant> {
        if name.len() > MAX_NAME_LEN {
            return Err("Device name is too long for a guest grant.".into());
        }
        let mut unique_scopes = BTreeSet::new();
        for scope in only {
            let valid = validate_scope(&scope)?;
            unique_scopes.insert(valid);
        }
        if unique_scopes.len() > MAX_SCOPES_PER_GRANT {
            return Err(Failure::Message(format!(
                "A guest grant can have at most {MAX_SCOPES_PER_GRANT} scopes."
            )));
        }
        let allowed_services = if unique_scopes.is_empty() {
            None
        } else {
            Some(unique_scopes.into_iter().collect())
        };
        let expires_at = ttl.map(|d| now.saturating_add(d.as_secs()));
        let peer_id = peer.text();
        let grant = Grant {
            peer_id: peer_id.clone(),
            name: name.to_owned(),
            allowed_services,
            expires_at,
            created_at: now,
        };

        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        let mut next = state.grants.clone();
        next.retain(|g| g.peer_id != peer_id);
        if next.len() >= MAX_GRANTS {
            return Err(Failure::Message(format!(
                "Guest grant limit reached (maximum {MAX_GRANTS})."
            )));
        }
        next.push(grant.clone());
        self.persist_locked(&mut state, next)?;
        Ok(grant)
    }

    fn find(&self, peer: Id) -> Result<Option<Grant>> {
        let peer_id = peer.text();
        Ok(self.list()?.into_iter().find(|g| g.peer_id == peer_id))
    }

    fn restore(&self, peer: Id, grant: Option<Grant>) -> Result<()> {
        let peer_id = peer.text();
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        let mut next = state.grants.clone();
        next.retain(|g| g.peer_id != peer_id);
        next.extend(grant);
        self.persist_locked(&mut state, next)
    }

    pub fn rename(&self, peer: Id, name: &str) -> Result<()> {
        let peer_id = peer.text();
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        let mut next = state.grants.clone();
        let Some(grant) = next.iter_mut().find(|g| g.peer_id == peer_id) else {
            return Ok(());
        };
        grant.name = name.to_owned();
        self.persist_locked(&mut state, next)
    }

    pub fn remove(&self, peer: Id) -> Result<()> {
        let peer_id = peer.text();
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        let before = state.grants.len();
        let mut next = state.grants.clone();
        next.retain(|g| g.peer_id != peer_id);
        if next.len() == before {
            return Ok(());
        }
        self.persist_locked(&mut state, next)
    }

    fn remove_matching(&self, peer_id: &str, expires_at: Option<u64>) -> Result<()> {
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        let before = state.grants.len();
        let mut next = state.grants.clone();
        next.retain(|g| !(g.peer_id == peer_id && g.expires_at == expires_at));
        if next.len() == before {
            return Ok(());
        }
        self.persist_locked(&mut state, next)
    }

    pub fn list(&self) -> Result<Vec<Grant>> {
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        Ok(state.grants.clone())
    }

    pub fn check(&self, peer: Id, capability: &str) -> Result<()> {
        self.check_at(peer, capability, now_secs())
    }

    fn check_at(&self, peer: Id, capability: &str, now: u64) -> Result<()> {
        let peer_id = peer.text();
        let (local, synced) = {
            let mut state = self.lock()?;
            self.reload_locked(&mut state)?;
            (
                state.grants.iter().find(|g| g.peer_id == peer_id).cloned(),
                state.synced.iter().find(|g| g.peer_id == peer_id).cloned(),
            )
        };
        if let Some(grant) = local {
            enforce_restriction(
                grant.allowed_services.as_deref(),
                grant.expires_at,
                capability,
                now,
            )?;
        }
        if let Some(grant) = synced {
            enforce_restriction(
                grant.allowed_services.as_deref(),
                grant.expires_at,
                capability,
                now,
            )?;
        }
        Ok(())
    }

    pub fn permits(&self, peer: Id, capability: &str) -> bool {
        self.check(peer, capability).is_ok()
    }

    pub async fn sweep_expired(&self, net: &LeyNet) -> Result<usize> {
        let snapshot = net.snapshot()?;
        if snapshot.owner != Some(true) {
            return Ok(0);
        }
        let now = now_secs();
        let expired: Vec<Grant> = {
            let mut state = self.lock()?;
            self.reload_locked(&mut state)?;
            state
                .grants
                .iter()
                .filter(|g| g.expires_at.is_some_and(|exp| now >= exp))
                .cloned()
                .collect()
        };
        if expired.is_empty() {
            return Ok(0);
        }

        let mut revoked = 0usize;
        let mut first_error: Option<Failure> = None;

        for grant in expired {
            let id = Id::parse(&grant.peer_id)?;
            let remove_entry = match net.revoke(id).await {
                Ok(()) => {
                    eprintln!(
                        "Revoked expired guest {} ({}).",
                        sanitize_display(&grant.name),
                        grant.peer_id
                    );
                    revoked += 1;
                    true
                }
                Err(Error::NoRoute | Error::Configuration) => {
                    // Peer is already absent from the roster; clean up the stale grant record.
                    true
                }
                Err(Error::State) => {
                    // `Error::State` can occur if an invitation is currently active while the
                    // peer is still in the roster; only drop the grant if the peer is already gone.
                    match net.snapshot() {
                        Ok(current) => !current.peers.iter().any(|p| p.id == grant.peer_id),
                        Err(e) => {
                            if first_error.is_none() {
                                first_error = Some(e.into());
                            }
                            false
                        }
                    }
                }
                Err(e) => {
                    if first_error.is_none() {
                        first_error = Some(e.into());
                    }
                    false
                }
            };

            if remove_entry
                && let Err(e) = self.remove_matching(&grant.peer_id, grant.expires_at)
                && first_error.is_none()
            {
                first_error = Some(e);
            }
        }

        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(revoked)
    }

    pub fn format_table(&self) -> Result<String> {
        self.format_table_at(now_secs())
    }

    fn format_table_at(&self, now: u64) -> Result<String> {
        let grants = self.list()?;
        if grants.is_empty() {
            return Ok("No active guest grants.".into());
        }
        let rows: Vec<(String, String, String, String)> = grants
            .iter()
            .map(|g| {
                let device = sanitize_display(&g.name);
                let scope = match &g.allowed_services {
                    None => "all".to_owned(),
                    Some(scopes) if scopes.is_empty() => "none".to_owned(),
                    Some(scopes) => scopes.join(","),
                };
                let expires = format_remaining(g.expires_at, now);
                (device, g.peer_id.clone(), scope, expires)
            })
            .collect();

        let device_w = rows
            .iter()
            .map(|r| r.0.chars().count())
            .max()
            .unwrap_or(0)
            .max("DEVICE".len())
            + 2;
        let id_w = rows
            .iter()
            .map(|r| r.1.chars().count())
            .max()
            .unwrap_or(0)
            .max("ID".len())
            + 2;
        let scope_w = rows
            .iter()
            .map(|r| r.2.chars().count())
            .max()
            .unwrap_or(0)
            .max("SCOPE".len())
            + 2;

        let mut out = format!(
            "{:<device_w$}{:<id_w$}{:<scope_w$}EXPIRES",
            "DEVICE", "ID", "SCOPE"
        );
        for (device, id, scope, expires) in rows {
            out.push_str(&format!(
                "\n{device:<device_w$}{id:<id_w$}{scope:<scope_w$}{expires}"
            ));
        }
        Ok(out)
    }
}

/// Periodically revoke any guest grants whose TTL has elapsed.
pub async fn enforce(node: Arc<Node>) -> Result<()> {
    let mut tick = tokio::time::interval(ENFORCE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_error: Option<String> = None;
    loop {
        tick.tick().await;
        match node.grants.sweep_expired(&node.net).await {
            Ok(_) => {
                last_error = None;
            }
            Err(e) => {
                if node.net.snapshot().is_err() {
                    return Ok(());
                }
                let text = e.to_string();
                if last_error.as_deref() != Some(text.as_str()) {
                    eprintln!("Could not sweep expired guest grants: {text}");
                    last_error = Some(text);
                }
            }
        }
    }
}

enum SyncOutcome {
    Synced(usize),
    Idle,
}

fn next_sync_backoff(current: Duration) -> Duration {
    current
        .checked_mul(2)
        .unwrap_or(SYNC_MAX_BACKOFF)
        .min(SYNC_MAX_BACKOFF)
}

/// The owner's policy, or None if `node` already has it.
async fn fetch_policy_with_client(
    node: &Node,
    client: &ServiceClient,
) -> Result<Option<GrantPolicyFile>> {
    let have = GrantPolicyFile::encode(node.grants.synced_list()?)?;
    let request = serde_json::to_vec(&PolicyRequest {
        have: hex::encode(Sha256::digest(have)),
    })?;
    let mut responses = client.call(request, SYNC_TIMEOUT).await?;
    let mut body = Vec::new();
    while let Some(part) = responses.next().await? {
        if (body.len() + part.len()) as u64 > MAX_FILE_BYTES {
            return Err(Error::Packet.into());
        }
        body.extend_from_slice(&part);
    }
    if body.is_empty() {
        return Ok(None);
    }
    let policy: GrantPolicyFile = serde_json::from_slice(&body)
        .map_err(|_| Failure::from("Owner grant policy response is malformed."))?;
    validate_policy_file(&policy)?;
    Ok(Some(policy))
}

async fn sync_once_with_client(
    node: &Node,
    cached: &mut Option<(Id, ServiceClient)>,
) -> Result<SyncOutcome> {
    let snapshot = node.snapshot()?;
    if snapshot.owner != Some(false) {
        *cached = None;
        return Ok(SyncOutcome::Idle);
    }
    let Some(owner_peer) = node.net.owner()? else {
        *cached = None;
        return Ok(SyncOutcome::Idle);
    };
    let status = owner_peer.status()?;
    if !status.online {
        *cached = None;
        return Ok(SyncOutcome::Idle);
    }

    let owner_id = owner_peer.id();
    let reused = cached
        .as_ref()
        .is_some_and(|(cached_id, _)| *cached_id == owner_id);
    if !reused {
        *cached = None;
        let service = grants_service_name(&status.id);
        let client = tokio::time::timeout(SYNC_TIMEOUT, owner_peer.service_client(&service))
            .await
            .map_err(|_| Failure::Network(Error::ServiceUnavailable))??;
        *cached = Some((owner_id, client));
    }

    let policy = match cached.as_ref() {
        Some((_, client)) => match fetch_policy_with_client(node, client).await {
            Ok(policy) => policy,
            Err(err) => {
                *cached = None;
                if reused {
                    // The cached channel may have closed after an owner restart;
                    // try reopening once before propagating the error.
                    let service = grants_service_name(&status.id);
                    let client =
                        tokio::time::timeout(SYNC_TIMEOUT, owner_peer.service_client(&service))
                            .await
                            .map_err(|_| Failure::Network(Error::ServiceUnavailable))??;
                    let policy = fetch_policy_with_client(node, &client).await?;
                    *cached = Some((owner_id, client));
                    policy
                } else {
                    return Err(err);
                }
            }
        },
        None => return Err(Error::State.into()),
    };

    if let Some(policy) = policy {
        node.grants.replace_synced(policy.grants)?;
    }
    Ok(SyncOutcome::Synced(node.grants.synced_list()?.len()))
}

/// Pull the latest owner-authoritative grant policy once (member-only, no-op on owner).
pub async fn sync_once(node: &Node) -> Result<usize> {
    let mut cached = None;
    match sync_once_with_client(node, &mut cached).await? {
        SyncOutcome::Synced(count) => Ok(count),
        SyncOutcome::Idle => Ok(0),
    }
}

/// Send a policy of any size in as many messages as it needs.
async fn send_policy(mut request: Request, policy: &[u8], have: &str) -> Result<()> {
    if have != hex::encode(Sha256::digest(policy)) {
        for part in policy.chunks(POLICY_PART) {
            request.chunk(part).await?;
        }
    }
    Ok(request.finish().await?)
}

/// Serve owner-authoritative grant policies on the owner, or continuously sync
/// them from the authenticated owner peer on non-owner members.
pub async fn distribute(node: Arc<Node>) -> Result<()> {
    let (own_id, is_owner) = loop {
        let snapshot = node.snapshot()?;
        if let Some(owner_flag) = snapshot.owner {
            break (snapshot.id, owner_flag);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    if is_owner {
        let mut services = node
            .net
            .serve(&grants_service_name(&own_id))
            .allow_members();
        loop {
            let request = match services.accept().await {
                Ok(request) => request,
                Err(_) => {
                    node.net.snapshot()?;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let node = node.clone();
            tokio::spawn(async move {
                if request.body.len() > MAX_POLICY_REQUEST_BYTES {
                    return;
                }
                let asked: PolicyRequest =
                    serde_json::from_slice(&request.body).unwrap_or_default();
                let policy = match node.grants.policy_snapshot() {
                    Ok(policy) => policy,
                    Err(e) => {
                        eprintln!("Could not send guest limits to other devices: {e}");
                        return;
                    }
                };
                let _ = send_policy(request, &policy, &asked.have).await;
            });
        }
    } else {
        let mut cached: Option<(Id, ServiceClient)> = None;
        let mut delay = SYNC_INTERVAL;
        loop {
            if node.net.snapshot().is_err() {
                return Ok(());
            }
            match sync_once_with_client(&node, &mut cached).await {
                Ok(SyncOutcome::Synced(_) | SyncOutcome::Idle) => {
                    delay = SYNC_INTERVAL;
                }
                Err(_) => {
                    delay = next_sync_backoff(delay);
                }
            }
            tokio::time::sleep(delay).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(byte: u8) -> Id {
        Id::from_bytes([byte; 8])
    }

    #[test]
    fn parse_ttl_accepts_simple_and_compound_durations() {
        assert_eq!(parse_ttl("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_ttl("6s").unwrap(), Duration::from_secs(6));
        assert_eq!(parse_ttl("30m").unwrap(), Duration::from_secs(1_800));
        assert_eq!(parse_ttl("4h").unwrap(), Duration::from_secs(14_400));
        assert_eq!(parse_ttl("7d").unwrap(), Duration::from_secs(604_800));
        assert_eq!(parse_ttl("30d").unwrap(), Duration::from_secs(2_592_000));
        assert_eq!(parse_ttl("1h30m").unwrap(), Duration::from_secs(5_400));
        assert_eq!(parse_ttl("2d12h").unwrap(), Duration::from_secs(216_000));
        assert_eq!(parse_ttl("1d2h3m4s").unwrap(), Duration::from_secs(93_784));
    }

    #[test]
    fn parse_ttl_rejects_out_of_bounds_and_malformed_specs() {
        for bad in [
            "",
            "0s",
            "0m",
            "0h0m",
            "4s",
            "30d1s",
            "31d",
            "-5m",
            "+5m",
            "10",
            "1h30",
            "1w",
            "1H",
            "1h2h",
            "10s5s",
            " 10s",
            "10s ",
            "1h 30m",
            "s",
            "99999999999999999999999s",
            "99999999999999999d",
            "1h-30m",
        ] {
            assert!(parse_ttl(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn validate_scope_accepts_valid_and_rejects_invalid() {
        for ok in [
            "ssh",
            "staging-db",
            "echo",
            "a",
            "files",
            "proxy",
            "pipe",
            "sync:notes",
            "sync:work-docs-2",
            "pipe:backup",
            &"a".repeat(32),
            &format!("sync:{}", "b".repeat(32)),
            &format!("pipe:{}", "c".repeat(32)),
        ] {
            assert_eq!(validate_scope(ok).unwrap(), ok, "{ok:?}");
        }

        for bad in [
            "",
            "SSH",
            "Files",
            "Proxy",
            "Sync:notes",
            "sync:Notes",
            "pipe:Backup",
            " staging",
            "staging ",
            "staging db",
            "staging_db",
            "staging.db",
            "ssh\n",
            "ssh\0",
            "sync:",
            "pipe:",
            ":echo",
            "files:foo",
            "proxy:http",
            "sync:a:b",
            "pipe:a:b",
            "other:foo",
            &"a".repeat(33),
            &format!("sync:{}", "b".repeat(33)),
            &format!("pipe:{}", "c".repeat(33)),
        ] {
            assert!(validate_scope(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn store_persists_deduplicates_reloads_and_checks_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let store = GrantStore::open_path(dir.path()).unwrap();
        assert!(store.list().unwrap().is_empty());

        let member = peer(0x01);
        let contractor = peer(0x02);
        let piped = peer(0x03);
        let timed = peer(0x04);

        // Ordinary full member without a grant is always permitted.
        assert!(store.check_at(member, "files", 1_000).is_ok());
        assert!(store.check_at(member, "echo", 1_000).is_ok());
        assert!(store.permits(member, "proxy"));

        // Scoped + time-limited guest: scopes deduplicated and sorted.
        let g = store
            .record_at(
                contractor,
                "contractor",
                vec![
                    "sync:notes".into(),
                    "echo".into(),
                    "echo".into(),
                    "files".into(),
                ],
                Some(Duration::from_secs(600)),
                1_000,
            )
            .unwrap();
        assert_eq!(
            g.allowed_services,
            Some(vec![
                "echo".to_owned(),
                "files".to_owned(),
                "sync:notes".to_owned()
            ])
        );
        assert_eq!(g.created_at, 1_000);
        assert_eq!(g.expires_at, Some(1_600));

        // Permissions before expiry.
        assert!(store.check_at(contractor, "echo", 1_599).is_ok());
        assert!(store.check_at(contractor, "files", 1_599).is_ok());
        assert!(store.check_at(contractor, "sync:notes", 1_599).is_ok());
        let denied = store.check_at(contractor, "secret", 1_599).unwrap_err();
        assert!(
            denied
                .to_string()
                .contains("guest grant does not permit 'secret'"),
            "{denied}"
        );
        assert!(store.check_at(contractor, "sync:other", 1_599).is_err());
        assert!(store.check_at(contractor, "proxy", 1_599).is_err());

        // Refused at and after expiry.
        let expired = store.check_at(contractor, "echo", 1_600).unwrap_err();
        assert!(expired.to_string().contains("expired"), "{expired}");
        assert!(store.check_at(contractor, "echo", 1_601).is_err());

        // `pipe` wildcard vs `pipe:<name>` exact scope.
        store
            .record_at(piped, "piped", vec!["pipe".into()], None, 1_000)
            .unwrap();
        assert!(store.check_at(piped, "pipe", 5_000).is_ok());
        assert!(store.check_at(piped, "pipe:backup", 5_000).is_ok());
        assert!(store.check_at(piped, "pipe:default", 5_000).is_ok());
        assert!(store.check_at(piped, "pipe:BadName", 5_000).is_err());
        assert!(store.check_at(piped, "echo", 5_000).is_err());

        // Replace `piped` with exact `pipe:backup` scope.
        store
            .record_at(piped, "piped", vec!["pipe:backup".into()], None, 1_050)
            .unwrap();
        assert!(store.check_at(piped, "pipe:backup", 5_000).is_ok());
        assert!(store.check_at(piped, "pipe:other", 5_000).is_err());
        assert!(store.check_at(piped, "pipe", 5_000).is_err());

        // TTL-only grant (`only` empty => `allowed_services: None`) permits all until expiry.
        let t = store
            .record_at(timed, "timed", vec![], Some(Duration::from_secs(30)), 2_000)
            .unwrap();
        assert_eq!(t.allowed_services, None);
        assert!(store.check_at(timed, "secret", 2_029).is_ok());
        assert!(store.check_at(timed, "proxy", 2_029).is_ok());
        assert!(store.check_at(timed, "secret", 2_030).is_err());

        // Separate store instance reads persisted state and observes external updates immediately.
        let reader = GrantStore::open_path(dir.path()).unwrap();
        assert_eq!(reader.list().unwrap().len(), 3);
        assert!(reader.check_at(contractor, "echo", 1_500).is_ok());

        store.remove(timed).unwrap();
        assert_eq!(reader.list().unwrap().len(), 2);
        assert!(reader.check_at(timed, "secret", 9_999).is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join("grants.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn store_fails_closed_on_corrupted_version_or_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("grants.json");

        // Unsupported version.
        fs::write(&file, r#"{"format_version":99,"grants":[]}"#).unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // Unknown field.
        fs::write(&file, r#"{"format_version":1,"grants":[],"extra":true}"#).unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // Corrupt JSON.
        fs::write(&file, b"{not valid json").unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // Non-canonical uppercase peer ID.
        fs::write(
            &file,
            r#"{"format_version":1,"grants":[{"peer_id":"0123456789ABCDEF","name":"bad","created_at":1}]}"#,
        )
        .unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // Duplicate peer_id entries fail closed.
        let dup = GrantFile {
            format_version: FORMAT_VERSION,
            grants: vec![
                Grant {
                    peer_id: peer(0x11).text(),
                    name: "first".into(),
                    allowed_services: Some(vec!["echo".into()]),
                    expires_at: None,
                    created_at: 1,
                },
                Grant {
                    peer_id: peer(0x11).text(),
                    name: "second".into(),
                    allowed_services: None,
                    expires_at: None,
                    created_at: 2,
                },
            ],
        };
        fs::write(&file, serde_json::to_vec(&dup).unwrap()).unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // Invalid scope inside grants.json fails closed.
        let bad_scope_file = GrantFile {
            format_version: FORMAT_VERSION,
            grants: vec![Grant {
                peer_id: peer(0x12).text(),
                name: "badscope".into(),
                allowed_services: Some(vec!["SSH".into()]),
                expires_at: None,
                created_at: 1,
            }],
        };
        fs::write(&file, serde_json::to_vec(&bad_scope_file).unwrap()).unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // Overly long device name fails closed.
        let long_name_file = GrantFile {
            format_version: FORMAT_VERSION,
            grants: vec![Grant {
                peer_id: peer(0x13).text(),
                name: "x".repeat(MAX_NAME_LEN + 1),
                allowed_services: None,
                expires_at: None,
                created_at: 1,
            }],
        };
        fs::write(&file, serde_json::to_vec(&long_name_file).unwrap()).unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // Symlink grants.json fails closed on Unix.
        #[cfg(unix)]
        {
            let target = dir.path().join("other.json");
            fs::write(&target, r#"{"format_version":1,"grants":[]}"#).unwrap();
            fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink(&target, &file).unwrap();
            assert!(GrantStore::open_path(dir.path()).is_err());
            fs::remove_file(&file).unwrap();
            fs::remove_file(&target).unwrap();
        }

        // Too many scopes (> 64).
        let scopes: Vec<String> = (0..=MAX_SCOPES_PER_GRANT)
            .map(|i| format!("svc-{i}"))
            .collect();
        let bad_scopes = GrantFile {
            format_version: FORMAT_VERSION,
            grants: vec![Grant {
                peer_id: peer(0x11).text(),
                name: "many".into(),
                allowed_services: Some(scopes.clone()),
                expires_at: None,
                created_at: 1,
            }],
        };
        fs::write(&file, serde_json::to_vec(&bad_scopes).unwrap()).unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // Recording > 64 unique scopes fails closed as well.
        fs::remove_file(&file).unwrap();
        let fresh = GrantStore::open_path(dir.path()).unwrap();
        assert!(
            fresh
                .record_at(peer(0x22), "many", scopes, None, 100)
                .is_err()
        );

        // Too many grants (> 1024).
        let many_grants: Vec<Grant> = (0..=MAX_GRANTS)
            .map(|i| Grant {
                peer_id: Id::from_bytes((i as u64).to_be_bytes()).text(),
                name: format!("g-{i}"),
                allowed_services: None,
                expires_at: None,
                created_at: 1,
            })
            .collect();
        let bad_count = GrantFile {
            format_version: FORMAT_VERSION,
            grants: many_grants,
        };
        fs::write(&file, serde_json::to_vec(&bad_count).unwrap()).unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // External corruption after open fails closed on check() / permits(),
        // and external deletion resets cleanly to empty.
        fs::remove_file(&file).unwrap();
        let store = GrantStore::open_path(dir.path()).unwrap();
        store
            .record_at(peer(0x01), "guest", vec!["echo".into()], None, 100)
            .unwrap();
        assert!(store.permits(peer(0x01), "echo"));
        assert!(!store.permits(peer(0x01), "secret"));
        fs::write(&file, b"corrupted").unwrap();
        assert!(store.check(peer(0x01), "echo").is_err());
        assert!(!store.permits(peer(0x01), "echo"));
        fs::remove_file(&file).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(store.permits(peer(0x01), "secret"));
    }

    #[test]
    fn format_remaining_covers_all_time_buckets() {
        assert_eq!(format_remaining(None, 1_000), "never");
        assert_eq!(format_remaining(Some(1_000), 1_000), "expired");
        assert_eq!(format_remaining(Some(999), 1_000), "expired");
        assert_eq!(format_remaining(Some(1_005), 1_000), "in 5s");
        assert_eq!(format_remaining(Some(1_060), 1_000), "in 1m");
        assert_eq!(format_remaining(Some(1_090), 1_000), "in 1m 30s");
        assert_eq!(format_remaining(Some(4_600), 1_000), "in 1h");
        assert_eq!(
            format_remaining(Some(1_000 + 3 * 3_600 + 42 * 60 + 5), 1_000),
            "in 3h 42m"
        );
        assert_eq!(format_remaining(Some(1_000 + 86_400), 1_000), "in 1d");
        assert_eq!(
            format_remaining(Some(1_000 + 2 * 86_400 + 12 * 3_600 + 300), 1_000),
            "in 2d 12h"
        );
    }

    #[test]
    fn format_table_displays_columns_scopes_and_remaining_times() {
        let dir = tempfile::tempdir().unwrap();
        let store = GrantStore::open_path(dir.path()).unwrap();
        assert_eq!(
            store.format_table_at(1_000).unwrap(),
            "No active guest grants."
        );

        let a = peer(0x0a);
        let b = peer(0x0b);
        let c = peer(0x0c);
        let d = peer(0x0d);
        store
            .record_at(
                a,
                "alpha",
                vec!["echo".into()],
                Some(Duration::from_secs(3 * 3_600 + 42 * 60 + 15)),
                1_000,
            )
            .unwrap();
        store
            .record_at(b, "beta", vec!["files".into(), "echo".into()], None, 1_000)
            .unwrap();
        store
            .record_at(c, "gamma", vec![], Some(Duration::from_secs(5)), 1_000)
            .unwrap();
        store
            .record_at(
                d,
                "delta",
                vec!["proxy".into()],
                Some(Duration::from_secs(5)),
                990,
            )
            .unwrap();

        let table = store.format_table_at(1_000).unwrap();
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 5, "{table}");
        assert!(
            lines[0].contains("DEVICE")
                && lines[0].contains("ID")
                && lines[0].contains("SCOPE")
                && lines[0].contains("EXPIRES")
        );
        assert!(
            table.contains("alpha") && table.contains("in 3h 42m"),
            "{table}"
        );
        assert!(
            table.contains("beta") && table.contains("echo,files") && table.contains("never"),
            "{table}"
        );
        assert!(
            table.contains("gamma") && table.contains("all") && table.contains("in 5s"),
            "{table}"
        );
        assert!(
            table.contains("delta") && table.contains("proxy") && table.contains("expired"),
            "{table}"
        );
    }

    #[test]
    fn sync_backoff_doubles_and_caps_at_thirty_seconds() {
        let mut delay = SYNC_INTERVAL;
        delay = next_sync_backoff(delay);
        assert_eq!(delay, Duration::from_secs(2));
        delay = next_sync_backoff(delay);
        assert_eq!(delay, Duration::from_secs(4));
        delay = next_sync_backoff(delay);
        assert_eq!(delay, Duration::from_secs(8));
        delay = next_sync_backoff(delay);
        assert_eq!(delay, Duration::from_secs(16));
        delay = next_sync_backoff(delay);
        assert_eq!(delay, Duration::from_secs(30));
        delay = next_sync_backoff(delay);
        assert_eq!(delay, Duration::from_secs(30));
        assert_eq!(next_sync_backoff(Duration::MAX), Duration::from_secs(30));
    }

    /// An owner on this computer and one device that has entered its code.
    async fn invited(root: &Path) -> Result<(Node, PendingApproval, LeyNet)> {
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        let home = Home::locate(Some(root.join("owner")))?;
        home.create(
            None,
            Some(format!("127.0.0.1:{port}")),
            Some(String::new()),
            None,
            false,
            1,
            false,
        )?;
        let owner = Node::open(&home).await?;
        assert_eq!(owner.owns(&owner.snapshot()?), Some(true));
        let guest = LeyNet::builder()
            .identity(leynet_host::identity::Identity::generate()?)
            .namespace("leynet.cli")
            .storage(leynet_host::MemoryStorage::default())
            .build()
            .await?;
        let code = owner.net.invite_with_access(crate::node::ACCESS).await?;
        let joining = guest.clone();
        tokio::spawn(async move { joining.pair(code).await });
        let pending = owner.net.review().await?;
        Ok((owner, pending, guest))
    }

    fn limits() -> Limits {
        Limits::new(&["files".into()], Some("1h")).unwrap()
    }

    #[tokio::test]
    async fn a_guest_has_its_limits_from_the_moment_it_is_a_member() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, pending, _guest) = invited(root.path()).await?;
        let id = pending.enrollment().peer;
        let mut admitting = Box::pin(admit(&owner, pending, Some("guest".into()), limits()));
        // Stop waiting as soon as the device is in, like Ctrl-C would.
        loop {
            tokio::select! {
                biased;
                () = tokio::time::sleep(Duration::from_millis(1)) => {}
                done = &mut admitting => drop(done?),
            }
            if owner.snapshot()?.peers.iter().any(|p| p.id == id.text()) {
                break;
            }
        }
        drop(admitting);
        assert!(owner.grants.permits(id, "files"));
        assert!(!owner.grants.permits(id, "proxy"));
        owner.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_guest_leaves_no_limits_and_old_ones_do_not_linger() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, pending, _guest) = invited(root.path()).await?;
        let id = pending.enrollment().peer;
        owner.net.cancel_invite().await?;
        assert!(admit(&owner, pending, None, limits()).await.is_err());
        assert!(owner.grants.list()?.is_empty());
        owner.close().await;

        let root = tempfile::tempdir()?;
        let (owner, pending, _guest) = invited(root.path()).await?;
        let id_again = pending.enrollment().peer;
        assert_ne!(id, id_again);
        // An interrupted approval saved limits, but the device never joined.
        owner
            .grants
            .record(id_again, "old", vec!["files".into()], None)?;
        let (_, name) = admit(&owner, pending, Some("laptop".into()), Limits::default()).await?;
        assert_eq!(name, "laptop");
        assert!(owner.grants.permits(id_again, "proxy"));
        owner.close().await;
        Ok(())
    }

    #[test]
    fn limits_are_checked_before_there_is_a_guest() {
        let many: Vec<_> = (0..=MAX_SCOPES_PER_GRANT)
            .map(|n| format!("svc-{n}"))
            .collect();
        assert!(Limits::new(&many, None).is_err());
        assert!(Limits::new(&many[1..], Some("1h")).is_ok());
        assert!(Limits::new(&["files".into(), String::new()], None).is_err());
        assert!(Limits::new(&[], Some("1s")).is_err());
        let twice = Limits::new(&["files".into(), "files".into()], None).unwrap();
        assert_eq!(twice.only(), ["files"]);
    }
}

//! Scoped, time-limited guest invitations (`--ttl`, `--only`, `leynet grants`).
//!
//! The owner keeps the limits. It tells the other devices who belongs to the
//! network, what it calls them and what its guests may do, and they refuse
//! everyone that it has not listed. A device that has not heard from the owner yet
//! trusts only the owner. Names are only for people. Rights belong to an ID.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use leynet_host::{
    Error, LeyNet, Peer, PendingApproval, Request, ServiceClient,
    identity::Id,
    mesh::{LIMIT, Status},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::home::Home;
use crate::node::Node;
use crate::{Failure, Result};

const FORMAT_VERSION: u32 = 1;
const MAX_GRANTS: usize = 1_024;
const MAX_SCOPES_PER_GRANT: usize = 64;
const MAX_NAME_LEN: usize = 256;
/// The longest name of a device that a network accepts, in bytes.
const MAX_DEVICE_NAME: usize = 64;
const MAX_FILE_BYTES: u64 = 4 << 20;
/// The owner's word also lists every device. An ID takes 19 bytes there, and a
/// name up to 131, because JSON needs two for some characters.
const MAX_POLICY_BYTES: u64 = MAX_FILE_BYTES + 150 * (LIMIT as u64 + 1);
/// Part of a policy that fits in one reply message.
const POLICY_PART: usize = 60 * 1024;
const MAX_POLICY_REQUEST_BYTES: usize = 256;
const MIN_TTL_SECS: u64 = 5;
const MAX_TTL_SECS: u64 = 30 * 24 * 3_600;
const ENFORCE_INTERVAL: Duration = Duration::from_millis(500);
const SYNC_INTERVAL: Duration = Duration::from_millis(1_000);
const SYNC_MAX_BACKOFF: Duration = Duration::from_secs(30);
const SYNC_TIMEOUT: Duration = Duration::from_secs(5);
/// How often a device looks whether the owner is there.
const LOOK: Duration = Duration::from_millis(200);
/// How long a device that is removed gets to hear of it. It asks every second.
const GOODBYE: Duration = Duration::from_secs(4);
/// How old the answer to a device may be. The owner of a large network does not
/// put it together again for each one.
const FRESH: Duration = Duration::from_millis(250);
/// Time for the owner's word about a device that has only just joined.
const GRACE: Duration = Duration::from_secs(4);
/// How often an open connection is held against the limits.
pub const WATCH: Duration = Duration::from_millis(400);
/// Time for other devices to connect to a process that has just started, and
/// then to hear what changed.
const CONNECT: Duration = Duration::from_secs(4);
const HAND_OVER: Duration = Duration::from_secs(5);
/// The same if nothing changed here. A device can have missed an earlier change.
const CATCH_UP: Duration = Duration::from_secs(2);

/// Shown on the device that asks. Neither of the two can change this.
const UNKNOWN: &str = "That device has not heard from the owner of the network that this one may \
                       use it. Run leynet up on the owner's device until both have connected to it.";
/// Why a device does not belong to its network any more, and what to do then.
const REMOVED: &str = "The owner has removed this device from the network.";
const EXPIRED: &str = "The time of this guest is over.";
pub const REJOIN: &str = "Run leynet leave here, and leynet join with a new invitation.";

/// Shown on a device that knows nobody but the owner.
pub const UNINFORMED: &str = "The owner has not told this device yet who may use it, so only the \
                              owner can. Run leynet up on the owner's device until this one has \
                              connected to it.";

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
    /// What the other devices call this one, if it owns the network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    grants: Vec<Grant>,
}

/// What the owner tells the others about one guest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantPolicyEntry {
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_services: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// A later version can add fields here that this one ignores. Not so in the limits
/// of a guest: whatever this version does not know may restrict it, and then the
/// whole list is refused. A new version of the format is for everything else.
#[derive(Serialize, Deserialize)]
struct GrantPolicyFile {
    format_version: u32,
    /// Every device in the network, sorted.
    members: Vec<String>,
    /// What the owner calls each of them, in the same order, or nothing at all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    names: Vec<String>,
    /// What the owner calls itself, if it has a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_name: Option<String>,
    grants: Vec<GrantPolicyEntry>,
}

/// The ID and the name of a device.
type Listed = (String, String);

/// The owner's word in the bytes that it sent, which both sides compare by digest.
struct Policy {
    file: GrantPolicyFile,
    data: Vec<u8>,
    digest: String,
}

impl Policy {
    fn new(
        owner_name: Option<String>,
        devices: Vec<Listed>,
        mut grants: Vec<GrantPolicyEntry>,
    ) -> Result<Self> {
        grants.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
        let (members, names) = devices.into_iter().unzip();
        let file = GrantPolicyFile {
            format_version: FORMAT_VERSION,
            members,
            names,
            owner_name,
            grants,
        };
        let data = serde_json::to_vec(&file)?;
        Ok(Self::with(file, data))
    }

    fn read(data: Vec<u8>) -> Result<Self> {
        let file: GrantPolicyFile = serde_json::from_slice(&data)
            .map_err(|_| Failure::from("The owner's list of devices and limits is malformed."))?;
        validate_policy_file(&file)?;
        Ok(Self::with(file, data))
    }

    fn with(file: GrantPolicyFile, data: Vec<u8>) -> Self {
        let digest = hex::encode(Sha256::digest(&data));
        Self { file, data, digest }
    }

    fn place(&self, device: &str) -> Option<usize> {
        let members = &self.file.members;
        members.binary_search_by(|m| m.as_str().cmp(device)).ok()
    }

    fn lists(&self, device: &str) -> bool {
        self.place(device).is_some()
    }

    fn name(&self, device: &str) -> Option<&str> {
        let place = self.place(device)?;
        self.file.names.get(place).map(String::as_str)
    }

    /// Whether it lists exactly these devices under these names.
    fn matches(&self, devices: &[Listed]) -> bool {
        let listed = self.file.members.iter().zip(&self.file.names);
        self.file.members.len() == devices.len()
            && listed.eq(devices.iter().map(|(id, name)| (id, name)))
    }

    fn limits(&self, device: &str) -> Option<&GrantPolicyEntry> {
        self.file.grants.iter().find(|g| g.peer_id == device)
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

/// Whose word counts on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Authority {
    /// It has not joined a network yet.
    Nobody,
    /// It owns the network, so its own list is complete.
    This,
    Owner(Id),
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
    /// What the others call this device, if it owns the network.
    name: Option<String>,
    grants: Vec<Grant>,
    stamp: Option<FileStamp>,
    /// None until the owner has told this device who belongs to the network.
    policy: Option<Policy>,
    policy_stamp: Option<FileStamp>,
    /// The policy could not be saved. It counts, but has to come once more.
    unsaved: bool,
    authority: Authority,
    /// Devices that this one is about to remove. They count as removed already.
    leaving: BTreeSet<String>,
}

/// The owner's word as it was at some moment.
struct Latest {
    at: Instant,
    /// How many changes there were by then. See [`GrantStore::invalidate`].
    changes: u64,
    /// The file with the limits that are in it, and the owner's own name.
    limits: Option<FileStamp>,
    policy: Arc<Policy>,
}

/// Takes a device back out of [`StoreState::leaving`], however its removal ends.
struct Leaving<'a>(&'a GrantStore, &'a str);
impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            state.leaving.remove(self.1);
        }
    }
}

/// What this process has told the other devices, or heard from their owner.
#[derive(Default)]
struct Served {
    /// When this device asked what the owner has answered last.
    answered: Option<Instant>,
    latest: Option<Latest>,
    /// What there was to tell when this process opened the network.
    first: Option<String>,
    /// The digest of what each device has.
    heard: BTreeMap<String, String>,
    /// The same as each device says itself when it asks. By then it has read it.
    kept: BTreeMap<String, String>,
}

/// Thread-safe persistent store for guest grants under `<home>/grants.json`
/// and for the owner's word under `<home>/owner-grants.json`.
pub struct GrantStore {
    path: PathBuf,
    policy_path: PathBuf,
    state: Mutex<StoreState>,
    served: Mutex<Served>,
    /// Counts what makes the latest policy out of date.
    changes: AtomicU64,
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
    if let Some(ref wanted) = name {
        let peer_id = id.text();
        node.is_free(wanted, Some(&peer_id))?;
    }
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
    node.grants.invalidate();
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

/// Nobody can see these characters, or they change how others look: line breaks,
/// commands for a terminal, the direction of writing and marks without a width.
fn unseen(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

fn sanitize_display(text: &str) -> String {
    text.chars().filter(|c| !unseen(*c)).take(64).collect()
}

/// Whether a device can have this name and everybody sees what it is.
pub fn is_device_name(name: &str) -> bool {
    (1..=MAX_DEVICE_NAME).contains(&name.len()) && name.trim() == name && !name.contains(unseen)
}

/// The name as the others get it. They refuse a list with one that they cannot
/// show, and the library allows some that [`is_device_name`] does not.
fn told(name: String) -> String {
    if is_device_name(&name) {
        return name;
    }
    let seen: String = name.chars().filter(|c| !unseen(*c)).collect();
    match seen.trim() {
        seen if is_device_name(seen) => seen.to_owned(),
        _ => "Device".to_owned(),
    }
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
    if file
        .name
        .as_deref()
        .is_some_and(|name| !is_device_name(name))
    {
        return Err("Guest grants file contains a wrong name for this device.".into());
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

fn load_from_disk(path: &Path) -> Result<(GrantFile, Option<FileStamp>)> {
    let nothing = GrantFile {
        format_version: FORMAT_VERSION,
        name: None,
        grants: Vec::new(),
    };
    if current_stamp(path)?.is_none() {
        return Ok((nothing, None));
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((nothing, None)),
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
    Ok((parsed, Some(stamp)))
}

pub fn owner_online(net: &LeyNet) -> bool {
    let owner = net.owner().ok().flatten();
    owner.is_some_and(|owner| owner.status().is_ok_and(|s| s.online))
}

fn canonical(device: &str) -> bool {
    Id::parse(device).is_ok_and(|id| id.text() == device)
}

fn validate_policy_file(file: &GrantPolicyFile) -> Result<()> {
    if file.format_version != FORMAT_VERSION {
        return Err("Unsupported version of the owner's list of devices and limits.".into());
    }
    if file.members.len() > LIMIT || file.grants.len() > MAX_GRANTS {
        return Err(Error::Capacity.into());
    }
    // Sorted, so that a device is found at once and is there only once.
    if !file.members.iter().all(|m| canonical(m)) || !file.members.is_sorted_by(|a, b| a < b) {
        return Err("The owner's list of devices is not in order.".into());
    }
    let named = file.names.is_empty() || file.names.len() == file.members.len();
    let mut names = file.names.iter().chain(&file.owner_name);
    if !named || !names.all(|name| is_device_name(name)) {
        return Err("The owner's list contains a wrong name.".into());
    }
    let mut seen_peers = BTreeSet::new();
    for grant in &file.grants {
        if !canonical(&grant.peer_id) || !seen_peers.insert(grant.peer_id.as_str()) {
            return Err("The owner's list of limits contains a wrong or repeated device.".into());
        }
        if let Some(scopes) = &grant.allowed_services {
            if scopes.len() > MAX_SCOPES_PER_GRANT {
                return Err(Error::Capacity.into());
            }
            for scope in scopes {
                validate_scope(scope)?;
            }
        }
    }
    Ok(())
}

/// The owner's word from the last time. If that cannot be read, this device
/// trusts only the owner, and gets it again from there.
fn load_policy_from_disk(path: &Path) -> Result<(Option<Policy>, Option<FileStamp>)> {
    if current_stamp(path)?.is_none() {
        return Ok((None, None));
    }
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((None, None)),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err("The owner's list of devices must be a regular file.".into());
    }
    let stamp = FileStamp::from_metadata(&meta);
    let mut data = Vec::new();
    file.take(MAX_POLICY_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_POLICY_BYTES {
        return Ok((None, Some(stamp)));
    }
    Ok((Policy::read(data).ok(), Some(stamp)))
}

/// The devices that the owner has enrolled, sorted.
fn enrolled(net: &LeyNet) -> Result<Vec<Listed>> {
    let peers = net.snapshot()?.peers.into_iter();
    let members = peers.filter(|p| p.access.service());
    let mut devices: Vec<_> = members.map(|p| (p.id, told(p.name))).collect();
    devices.sort_unstable();
    Ok(devices)
}

/// Removes a device and refuses it from now on. The list of refused devices has a
/// limit. Beyond that a removal has to do, because nobody comes back without an
/// invitation either.
async fn shut_out(net: &LeyNet, device: Id) -> leynet_host::Result<()> {
    match net.revoke(device).await {
        Err(Error::Capacity) => net.forget(device).await,
        done => done,
    }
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
        let policy_path = dir.join("owner-grants.json");
        let (own, stamp) = load_from_disk(&path)?;
        let (policy, policy_stamp) = load_policy_from_disk(&policy_path)?;
        Ok(Self {
            path,
            policy_path,
            state: Mutex::new(StoreState {
                name: own.name,
                grants: own.grants,
                stamp,
                policy,
                policy_stamp,
                unsaved: false,
                leaving: BTreeSet::new(),
                authority: Authority::Nobody,
            }),
            served: Mutex::default(),
            changes: AtomicU64::default(),
        })
    }

    /// Find out whose word counts here. `creator` tells the device that made a
    /// network without members from one that is still joining.
    pub fn obey(&self, net: &LeyNet, creator: bool) -> Result<()> {
        let authority = match net.snapshot()?.owner {
            Some(true) => Authority::This,
            None if creator => Authority::This,
            Some(false) => net
                .owner()?
                .map_or(Authority::Nobody, |owner| Authority::Owner(owner.id())),
            None => Authority::Nobody,
        };
        self.lock()?.authority = authority;
        if authority == Authority::This {
            // Remembers what the others can know so far. See `before_leaving`.
            self.policy(net, Duration::ZERO)?;
        }
        Ok(())
    }

    fn lock(&self) -> Result<MutexGuard<'_, StoreState>> {
        self.state.lock().map_err(|_| Error::State.into())
    }

    fn reload_locked(&self, state: &mut StoreState) -> Result<()> {
        let stamp = current_stamp(&self.path)?;
        if stamp != state.stamp {
            let (own, loaded_stamp) = load_from_disk(&self.path)?;
            (state.name, state.grants) = (own.name, own.grants);
            state.stamp = loaded_stamp;
        }
        let policy_stamp = current_stamp(&self.policy_path)?;
        if policy_stamp != state.policy_stamp {
            (state.policy, state.policy_stamp) = load_policy_from_disk(&self.policy_path)?;
        }
        Ok(())
    }

    /// Obey what the owner has sent, and save it.
    fn accept(&self, data: Vec<u8>) -> Result<()> {
        let policy = Policy::read(data)?;
        let mut state = self.lock()?;
        let saved = crate::home::replace(&self.policy_path, &policy.data);
        state.policy = Some(policy);
        state.unsaved = saved.is_err();
        saved?;
        state.policy_stamp = current_stamp(&self.policy_path)?;
        Ok(())
    }

    /// Why this device, which has this ID, does not belong to its network any more.
    /// None if it does, or if it has not heard of that.
    pub fn over(&self, own: &str) -> Option<&'static str> {
        let state = self.lock().ok()?;
        let policy = match state.authority {
            Authority::Owner(_) => state.policy.as_ref()?,
            _ => return None,
        };
        if !policy.lists(own) {
            return Some(REMOVED);
        }
        let end = policy.limits(own)?.expires_at?;
        (now_secs() >= end).then_some(EXPIRED)
    }

    /// Removes a device and refuses it from now on. If it is there, it hears that
    /// first, because nobody answers it afterwards.
    pub async fn dismiss(&self, net: &LeyNet, device: Id) -> Result<()> {
        let id = device.text();
        self.lock()?.leaving.insert(id.clone());
        self.invalidate();
        let _leaving = Leaving(self, &id);
        let there = net.peer(device).and_then(|peer| peer.status());
        if there.is_ok_and(|status| status.online) {
            let heard = async {
                while !self.has_read(net, &id) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            };
            let _ = tokio::time::timeout(GOODBYE, heard).await;
        }
        shut_out(net, device).await?;
        let _ = self.remove(device);
        self.invalidate();
        Ok(())
    }

    /// Makes the next member query see recent enrollments, renames, grant changes or
    /// removals immediately, and not the policy that was kept for a moment. This takes
    /// no lock, because those who call it can hold one.
    pub fn invalidate(&self) {
        self.changes.fetch_add(1, Ordering::Release);
    }

    /// Whether a device says that it has the newest list. If there is none, there is
    /// no point in waiting for that.
    fn has_read(&self, net: &LeyNet, device: &str) -> bool {
        let Ok(policy) = self.policy(net, FRESH / 4) else {
            return true;
        };
        let served = self.served.lock();
        served.is_ok_and(|served| served.kept.get(device) == Some(&policy.digest))
    }

    /// Whether the network knows every device on the owner's list by now. The two
    /// come on different ways, and a name is of no use before its device is there.
    pub fn all_there(&self, devices: &[Status], own: &str) -> bool {
        let Ok(state) = self.lock() else { return true };
        let Some(policy) = &state.policy else {
            return true;
        };
        let there: BTreeSet<_> = devices.iter().map(|d| d.id.as_str()).collect();
        let mut listed = policy.file.members.iter().map(String::as_str);
        listed.all(|id| id == own || there.contains(id))
    }

    fn is_leaving(&self, device: &str) -> bool {
        self.lock()
            .is_ok_and(|state| state.leaving.contains(device))
    }

    /// The limits that the owner has sent. None before it has sent anything.
    pub fn synced_list(&self) -> Result<Option<Vec<GrantPolicyEntry>>> {
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        Ok(state.policy.as_ref().map(|p| p.file.grants.clone()))
    }

    /// The digest of what the owner has sent, or nothing.
    fn have(&self) -> Result<String> {
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        let policy = state.policy.as_ref().filter(|_| !state.unsaved);
        Ok(policy.map_or_else(String::new, |p| p.digest.clone()))
    }

    /// Whether this device knows who belongs to its network.
    pub fn informed(&self) -> bool {
        self.lock().is_ok_and(|mut state| {
            self.reload_locked(&mut state).is_ok()
                && (state.authority == Authority::This || state.policy.is_some())
        })
    }

    /// Give the owner time to say who belongs to the network. False if it did not.
    pub async fn wait_informed(&self, limit: Duration) -> bool {
        let end = Instant::now() + limit;
        while !self.informed() {
            if Instant::now() >= end {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        true
    }

    /// The same for somebody who waits for the answer. Only an owner that is there
    /// gets a moment.
    pub async fn knows_soon(&self, net: &LeyNet) -> bool {
        self.informed() || owner_online(net) && self.wait_informed(CATCH_UP).await
    }

    /// Give each device the name that the owner has for it. It is the same on all
    /// devices, so the owner sees its names as the others do.
    pub fn name_devices(&self, devices: &mut [Status]) {
        let Ok(state) = self.lock() else { return };
        let (owner, policy) = match (state.authority, &state.policy) {
            (Authority::This, _) => {
                for device in devices {
                    device.name = told(std::mem::take(&mut device.name));
                }
                return;
            }
            (Authority::Owner(owner), Some(policy)) => (owner.text(), policy),
            _ => return,
        };
        for device in devices {
            let name = match device.id == owner {
                true => policy.file.owner_name.as_deref(),
                false => policy.name(&device.id),
            };
            if let Some(name) = name {
                name.clone_into(&mut device.name);
            }
        }
    }

    /// What the others call this device, which has this ID. None if nobody gave it
    /// a name, or if it has not heard so yet.
    pub fn own_name(&self, id: &str) -> Option<String> {
        let state = self.lock().ok()?;
        match state.authority {
            Authority::This => state.name.clone(),
            Authority::Owner(_) => state.policy.as_ref()?.name(id).map(str::to_owned),
            Authority::Nobody => None,
        }
    }

    /// Choose what the others call this device, which owns the network.
    pub fn call_this(&self, name: &str) -> Result<()> {
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        let grants = state.grants.clone();
        self.save_locked(&mut state, Some(name.to_owned()), grants)
    }

    /// What the owner tells the others, at most `age` old.
    fn policy(&self, net: &LeyNet, age: Duration) -> Result<Arc<Policy>> {
        let mut served = self.served.lock().map_err(|_| Error::State)?;
        let changes = self.changes.load(Ordering::Acquire);
        if let Some(latest) = &served.latest
            && latest.at.elapsed() < age
            && latest.changes == changes
        {
            return Ok(latest.policy.clone());
        }
        // The limits of a device are there before it joins and until it is gone.
        // So a device that is in both lists has the limits read in between.
        let leaving = self.lock()?.leaving.clone();
        let stays = |(id, _): &Listed| !leaving.contains(id);
        let mut before = enrolled(net)?;
        before.retain(stays);
        let (limits, name, grants) = {
            let mut state = self.lock()?;
            self.reload_locked(&mut state)?;
            // Members ask every second, and it is nearly always the same.
            if let Some(latest) = &mut served.latest
                && latest.limits == state.stamp
                && latest.policy.matches(&before)
            {
                (latest.at, latest.changes) = (Instant::now(), changes);
                return Ok(latest.policy.clone());
            }
            (state.stamp, state.name.clone(), state.grants.clone())
        };
        let grants = grants
            .into_iter()
            .map(|g| GrantPolicyEntry {
                peer_id: g.peer_id,
                allowed_services: g.allowed_services,
                expires_at: g.expires_at,
            })
            .collect();
        let was_there = |(id, _): &Listed| before.binary_search_by(|(b, _)| b.cmp(id)).is_ok();
        let after = enrolled(net)?.into_iter().filter(stays);
        let devices = after.filter(was_there).collect();
        let policy = Arc::new(Policy::new(name, devices, grants)?);
        served.first.get_or_insert_with(|| policy.digest.clone());
        served.latest = Some(Latest {
            at: Instant::now(),
            changes,
            limits,
            policy: policy.clone(),
        });
        Ok(policy)
    }

    fn heard(&self, device: String, digest: &str) {
        if let Ok(mut served) = self.served.lock() {
            served.heard.insert(device, digest.to_owned());
        }
    }

    fn persist_locked(&self, state: &mut StoreState, mut next: Vec<Grant>) -> Result<()> {
        next.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.peer_id.cmp(&b.peer_id)));
        let name = state.name.clone();
        self.save_locked(state, name, next)
    }

    fn save_locked(
        &self,
        state: &mut StoreState,
        name: Option<String>,
        grants: Vec<Grant>,
    ) -> Result<()> {
        let file = GrantFile {
            format_version: FORMAT_VERSION,
            name,
            grants,
        };
        validate_file(&file)?;
        let data = serde_json::to_vec_pretty(&file)?;
        crate::home::replace(&self.path, &data)?;
        let stamp = current_stamp(&self.path)?;
        (state.name, state.grants) = (file.name, file.grants);
        state.stamp = stamp;
        self.invalidate();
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
        let mut state = self.lock()?;
        self.reload_locked(&mut state)?;
        if state.leaving.contains(&peer_id) {
            return Err(UNKNOWN.into());
        }
        if let Some(grant) = state.grants.iter().find(|g| g.peer_id == peer_id) {
            let scopes = grant.allowed_services.as_deref();
            enforce_restriction(scopes, grant.expires_at, capability, now)?;
        }
        if [Authority::This, Authority::Owner(peer)].contains(&state.authority) {
            return Ok(());
        }
        let policy = state.policy.as_ref().filter(|p| p.lists(&peer_id));
        let policy = policy.ok_or(UNKNOWN)?;
        if let Some(grant) = policy.limits(&peer_id) {
            let scopes = grant.allowed_services.as_deref();
            enforce_restriction(scopes, grant.expires_at, capability, now)?;
        }
        Ok(())
    }

    /// Whether the owner has not said yet if this device belongs to the network.
    fn unknown(&self, peer: Id) -> bool {
        self.lock().is_ok_and(|state| {
            state.authority != Authority::This
                && state.authority != Authority::Owner(peer)
                && !state.policy.as_ref().is_some_and(|p| p.lists(&peer.text()))
        })
    }

    /// A device that has just joined can be faster than the owner's word about
    /// it, so give that a moment.
    pub async fn wait_known(&self, net: &LeyNet, peer: Id) {
        let end = Instant::now() + GRACE;
        while self.unknown(peer) && owner_online(net) && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Whether the owner has answered in this process.
    pub fn answered(&self) -> bool {
        self.served.lock().is_ok_and(|s| s.answered.is_some())
    }

    /// Whether this device knows everything that its owner did before `moment`.
    pub fn answered_since(&self, moment: Instant) -> bool {
        // The answer itself can be that old.
        let asked = self.served.lock().ok().and_then(|served| served.answered);
        asked.is_some_and(|asked| asked >= moment + FRESH)
    }

    /// Completes once `peer` may no longer use `capability`. A single failure does
    /// not count, because Windows cannot read a file while it is replaced.
    pub async fn ended(&self, peer: Id, capability: &str) {
        let mut refused = 0;
        while refused < 2 {
            tokio::time::sleep(WATCH).await;
            refused = match self.permits(peer, capability) {
                true => 0,
                false => refused + 1,
            };
        }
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
            let remove_entry = match shut_out(net, id).await {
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

fn next_sync_backoff(current: Duration) -> Duration {
    current
        .checked_mul(2)
        .unwrap_or(SYNC_MAX_BACKOFF)
        .min(SYNC_MAX_BACKOFF)
}

/// Take part in spreading the owner's word for as long as the network is open.
/// The owner tells the others, and they ask it. Every command does this, because
/// a short command can be the only time that the owner is there.
pub async fn keep_current(net: LeyNet, grants: Arc<GrantStore>) {
    let (own, owner) = loop {
        // Only a closed network has no snapshot.
        let Ok(snapshot) = net.snapshot() else { return };
        if let Some(owner) = snapshot.owner
            && grants.obey(&net, false).is_ok()
        {
            break (snapshot.id, owner);
        }
        tokio::time::sleep(LOOK).await;
    };
    match owner {
        true => tell(net, grants, &own).await,
        false => follow(net, grants, &own).await,
    }
}

/// The owner answers every device in its network.
async fn tell(net: LeyNet, grants: Arc<GrantStore>, own: &str) {
    let mut services = net.serve(&grants_service_name(own)).allow_members();
    loop {
        let request = match services.accept().await {
            Ok(request) => request,
            Err(_) if net.snapshot().is_err() => return,
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let (net, grants) = (net.clone(), grants.clone());
        tokio::spawn(async move {
            if request.body.len() > MAX_POLICY_REQUEST_BYTES {
                return;
            }
            let asked: PolicyRequest = serde_json::from_slice(&request.body).unwrap_or_default();
            let (store, device) = (grants.clone(), request.peer().id().text());
            if let Ok(mut served) = grants.served.lock() {
                served.kept.insert(device.clone(), asked.have.clone());
            }
            // The network can be busy for seconds while it creates an invitation.
            let current = tokio::task::spawn_blocking(move || {
                let policy = store.policy(&net, FRESH)?;
                // A device that joined a moment ago would take that for its removal.
                match policy.lists(&device) || store.is_leaving(&device) {
                    true => Ok(policy),
                    false => store.policy(&net, Duration::ZERO),
                }
            });
            // Without an answer the others keep to what they know. If the file
            // with the limits cannot be read, `enforce` says so.
            let Ok(Ok(policy)) = current.await else {
                return;
            };
            let device = request.peer().id().text();
            if send_policy(request, &policy, &asked.have).await.is_ok() {
                grants.heard(device, &policy.digest);
            }
        });
    }
}

/// Send a policy of any size in as many messages as it needs.
async fn send_policy(mut request: Request, policy: &Policy, have: &str) -> Result<()> {
    if have != policy.digest {
        for part in policy.data.chunks(POLICY_PART) {
            request.chunk(part).await?;
        }
    }
    Ok(request.finish().await?)
}

/// A member asks its owner again and again, whenever that is there.
async fn follow(net: LeyNet, grants: Arc<GrantStore>, own: &str) {
    let mut over = grants.over(own);
    let mut client = None;
    let mut delay = SYNC_INTERVAL;
    let mut said = String::new();
    loop {
        let pause = match ask_owner(&net, &grants, &mut client).await {
            Ok(true) => {
                delay = SYNC_INTERVAL;
                delay
            }
            Ok(false) => {
                delay = SYNC_INTERVAL;
                LOOK
            }
            Err(_) if net.snapshot().is_err() => return,
            Err(e) => {
                // An owner that is hard to reach is nothing to report.
                let text = e.to_string();
                if !matches!(e, Failure::Network(_)) && text != said {
                    eprintln!("Could not keep the owner's list of devices: {text}");
                    said = text;
                }
                delay = next_sync_backoff(delay);
                delay
            }
        };
        let now = grants.over(own);
        if let Some(why) = now.filter(|_| now != over) {
            eprintln!("{why} {REJOIN}");
        }
        over = now;
        tokio::time::sleep(pause).await;
    }
}

/// Bring this device up to date. False while the owner is away.
async fn ask_owner(
    net: &LeyNet,
    grants: &GrantStore,
    client: &mut Option<ServiceClient>,
) -> Result<bool> {
    let Some(owner) = net.owner()? else {
        *client = None;
        return Ok(false);
    };
    let status = owner.status()?;
    if !status.online {
        *client = None;
        return Ok(false);
    }
    let asked = Instant::now();
    let service = grants_service_name(&status.id);
    let connect = || async {
        let opening = tokio::time::timeout(SYNC_TIMEOUT, owner.service_client(&service));
        let opened = opening.await.map_err(|_| Error::ServiceUnavailable)?;
        Ok::<_, Failure>(opened?)
    };
    let previous = client.take();
    let again = previous.is_some();
    let mut current = match previous {
        Some(client) => client,
        None => connect().await?,
    };
    let mut answer = fetch(grants, &current).await;
    if answer.is_err() && again {
        // The owner may have started again since the last time.
        current = connect().await?;
        answer = fetch(grants, &current).await;
    }
    let data = answer?;
    *client = Some(current);
    if let Some(data) = data {
        grants.accept(data)?;
    }
    grants.served.lock().map_err(|_| Error::State)?.answered = Some(asked);
    Ok(true)
}

/// The owner's policy, or None if this device has it already.
async fn fetch(grants: &GrantStore, client: &ServiceClient) -> Result<Option<Vec<u8>>> {
    let request = serde_json::to_vec(&PolicyRequest {
        have: grants.have()?,
    })?;
    let mut responses = client.call(request, SYNC_TIMEOUT).await?;
    let mut body = Vec::new();
    while let Some(part) = responses.next().await? {
        if (body.len() + part.len()) as u64 > MAX_POLICY_BYTES {
            return Err(Error::Packet.into());
        }
        body.extend_from_slice(&part);
    }
    Ok((!body.is_empty()).then_some(body))
}

/// This process is about to end, and with it the only time that some devices
/// can hear from each other. The owner waits a moment until the devices that are
/// there have heard of a change, and returns the names of the others. A member
/// waits for its owner in the same way.
pub async fn before_leaving(node: &Node) -> Result<Vec<String>> {
    let started = Instant::now();
    let pause = || tokio::time::sleep(Duration::from_millis(50));
    if node.owns(&node.snapshot()?) != Some(true) {
        while owner_online(&node.net) && !node.grants.answered() && started.elapsed() < CATCH_UP {
            pause().await;
        }
        return Ok(Vec::new());
    }
    let mut age = Duration::ZERO;
    loop {
        let policy = node.grants.policy(&node.net, age)?;
        age = FRESH;
        let mut waiting = node.devices()?;
        let changed = {
            let served = node.grants.served.lock().map_err(|_| Error::State)?;
            waiting.retain(|d| served.heard.get(&d.id) != Some(&policy.digest));
            served.first.as_ref() != Some(&policy.digest)
        };
        let limit = if changed { HAND_OVER } else { CATCH_UP };
        let connecting = changed && node.opened.elapsed() < CONNECT;
        let useful = !waiting.is_empty() && (connecting || waiting.iter().any(|d| d.online));
        if !useful || started.elapsed() >= limit {
            waiting.retain(|_| changed);
            return Ok(waiting.into_iter().map(|d| d.name).collect());
        }
        pause().await;
    }
}

/// What to do about devices that have not heard of a change.
pub fn missed_note(names: &[String]) -> Option<String> {
    let name = |n: &String| sanitize_display(n);
    let (who, have, they) = match names {
        [] => return None,
        [one] => (name(one), "has", "it"),
        [one, two] => (format!("{} and {}", name(one), name(two)), "have", "they"),
        [one, two, rest @ ..] => (
            format!("{}, {} and {} more", name(one), name(two), rest.len()),
            "have",
            "they",
        ),
    };
    Some(format!(
        "{who} {have} not heard of this change yet. Run leynet up on this device until {they} \
         {have} connected."
    ))
}

#[cfg(test)]
mod random;

#[cfg(test)]
pub mod tests {
    use super::*;

    fn peer(byte: u8) -> Id {
        Id::from_bytes([byte; 8])
    }

    fn store(dir: &Path, authority: Authority) -> GrantStore {
        let store = GrantStore::open_path(dir).unwrap();
        store.lock().unwrap().authority = authority;
        store
    }

    /// The owner's word about some devices, in the order that it sends them.
    fn policy(devices: &[Id], limits: Vec<GrantPolicyEntry>) -> Vec<u8> {
        let mut devices: Vec<_> = devices
            .iter()
            .map(|d| (d.text(), format!("Device {}", &d.text()[12..])))
            .collect();
        devices.sort();
        Policy::new(None, devices, limits).unwrap().data
    }

    fn only(device: Id, scopes: &[&str], expires_at: Option<u64>) -> GrantPolicyEntry {
        GrantPolicyEntry {
            peer_id: device.text(),
            allowed_services: Some(scopes.iter().map(|s| s.to_string()).collect()),
            expires_at,
        }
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
        let store = store(dir.path(), Authority::This);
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
        let reader = self::store(dir.path(), Authority::This);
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
            name: None,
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
            name: None,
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
            name: None,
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
            name: None,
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
            name: None,
            grants: many_grants,
        };
        fs::write(&file, serde_json::to_vec(&bad_count).unwrap()).unwrap();
        assert!(GrantStore::open_path(dir.path()).is_err());

        // External corruption after open fails closed on check() / permits(),
        // and external deletion resets cleanly to empty.
        fs::remove_file(&file).unwrap();
        let store = store(dir.path(), Authority::This);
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

    /// A member trusts its owner, and otherwise only whom the owner has named.
    #[test]
    fn a_member_refuses_everyone_that_the_owner_has_not_named() {
        let dir = tempfile::tempdir().unwrap();
        let [owner, laptop, guest, stranger] = [1, 2, 3, 4].map(peer);
        let member = store(dir.path(), Authority::Owner(owner));
        // Nothing has arrived yet, so it does not know anybody else.
        assert!(!member.informed() && member.synced_list().unwrap().is_none());
        assert!(member.check_at(owner, "ssh", 10).is_ok());
        let refusal = member.check_at(laptop, "ssh", 10).unwrap_err().to_string();
        assert!(
            refusal.contains("Run leynet up on the owner's device"),
            "{refusal}"
        );

        let limits = vec![only(guest, &["files", "pipe"], Some(100))];
        member
            .accept(policy(&[laptop, guest], limits.clone()))
            .unwrap();
        assert_eq!(member.synced_list().unwrap(), Some(limits));
        let check = |store: &GrantStore| {
            assert!(store.informed());
            assert!(store.check_at(owner, "ssh", 200).is_ok());
            assert!(store.check_at(laptop, "ssh", 200).is_ok());
            assert!(store.check_at(guest, "files", 99).is_ok());
            assert!(store.check_at(guest, "pipe:backup", 99).is_ok());
            assert!(store.check_at(guest, "ssh", 99).is_err());
            assert!(store.check_at(guest, "files", 100).is_err());
            assert!(store.check_at(stranger, "files", 10).is_err());
        };
        check(&member);
        // It still knows after a restart, also while the owner is away.
        check(&store(dir.path(), Authority::Owner(owner)));
        // The owner itself needs nobody's word.
        assert!(
            store(dir.path(), Authority::This)
                .check(stranger, "ssh")
                .is_ok()
        );
        // Before it has joined a network it trusts nobody.
        assert!(
            store(dir.path(), Authority::Nobody)
                .check(owner, "ssh")
                .is_err()
        );

        // Without its limits a guest would have every right. So a device counts
        // only from the list that came with them.
        member.accept(policy(&[guest], vec![])).unwrap();
        assert!(member.permits(guest, "ssh") && !member.permits(laptop, "ssh"));
        // An earlier version named only the guests, and says nothing about the rest.
        let old = format!(
            r#"{{"format_version":1,"grants":[{{"peer_id":"{}","expires_at":9}}]}}"#,
            guest.text()
        );
        fs::write(dir.path().join("owner-grants.json"), old).unwrap();
        assert!(!member.informed() && !member.permits(laptop, "ssh"));
        assert!(member.permits(owner, "ssh"));
        fs::write(dir.path().join("owner-grants.json"), "{").unwrap();
        assert!(!store(dir.path(), Authority::Owner(owner)).informed());
    }

    /// A device as the library describes it.
    pub fn device(id: Id, name: &str) -> Status {
        serde_json::from_value(serde_json::json!({
            "id": id.text(), "name": name, "address": "10.0.0.1", "ipv6": "fd00::1",
            "mac": "", "online": true, "gateway": false, "path_revision": 0,
            "service_grant": true, "automatic": false, "relayed": false, "access": "services"
        }))
        .unwrap()
    }

    /// Everybody uses the owner's names. They are only words: a list without them is
    /// as good, and no name changes what a device may do.
    #[test]
    fn a_member_learns_the_names_with_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let [owner, laptop, phone, own] = [1, 2, 3, 4].map(peer);
        let member = store(dir.path(), Authority::Owner(owner));
        let names = |store: &GrantStore| {
            let mut all = [owner, laptop, phone].map(|id| device(id, "Peer 0000"));
            store.name_devices(&mut all);
            all.map(|d| d.name)
        };
        assert_eq!(names(&member), ["Peer 0000"; 3], "nothing has arrived yet");
        let listed = |id: Id, name: &str| (id.text(), name.to_owned());
        let list = |owner: Option<&str>, laptop_name: &str, phone_name: &str| {
            let all = vec![
                listed(laptop, laptop_name),
                listed(phone, phone_name),
                listed(own, "tablet"),
            ];
            Policy::new(owner.map(str::to_owned), all, vec![]).unwrap()
        };
        member.accept(list(None, "laptop", "phone").data).unwrap();
        assert_eq!(names(&member), ["Peer 0000", "laptop", "phone"]);
        assert_eq!(member.own_name(&own.text()).as_deref(), Some("tablet"));
        // The ID of another device as a name, and the owner's.
        let (name, id) = (laptop.text(), peer(9));
        member
            .accept(list(Some("desk"), &id.text(), &name).data)
            .unwrap();
        assert_eq!(names(&member), ["desk".into(), id.text(), name]);
        assert!(member.permits(laptop, "ssh") && !member.permits(id, "ssh"));
        // It still knows them after a restart, also while the owner is away.
        let again = store(dir.path(), Authority::Owner(owner));
        assert_eq!(names(&again), names(&member));

        // A list without names stays valid.
        let bare = format!(
            r#"{{"format_version":1,"members":["{}"],"grants":[]}}"#,
            laptop.text()
        );
        member.accept(bare.into_bytes()).unwrap();
        assert_eq!(names(&member), ["Peer 0000"; 3]);
        assert!(member.permits(laptop, "ssh") && !member.permits(phone, "ssh"));

        // One that nobody could show, or that does not say whose name it is, counts
        // as little as one with a wrong ID. What was there before stays.
        let good = list(Some("desk"), "laptop", "phone");
        let text = String::from_utf8(good.data.clone()).unwrap();
        assert!(Policy::read(good.data).is_ok());
        let long = "x".repeat(MAX_DEVICE_NAME + 1);
        for bad in [
            "",
            " laptop",
            "a\\nb",
            "a\\u001b[2Jb",
            "exe\u{202e}gnp",
            "lap\u{200b}top",
            "a\u{2028}b",
            &long,
        ] {
            for name in ["laptop", "desk"] {
                let quoted = |name: &str| format!("\"{name}\"");
                let wrong = text.replace(&quoted(name), &quoted(bad));
                assert_ne!(wrong, text);
                assert!(member.accept(wrong.into_bytes()).is_err(), "{bad:?}");
            }
        }
        for wrong in [
            text.replace(r#""laptop","#, ""),
            text.replace(r#""laptop","#, r#""laptop","laptop","#),
        ] {
            assert_ne!(wrong, text);
            assert!(member.accept(wrong.into_bytes()).is_err());
        }
        assert!(member.permits(laptop, "ssh") && !member.permits(phone, "ssh"));

        // A later version may say more about the network, but whatever it says
        // about a guest can be a restriction.
        let more = |list: &str| list.replacen('{', r#"{"motto":"hi","#, 1);
        member.accept(more(&text).into_bytes()).unwrap();
        assert_eq!(names(&member), ["desk", "laptop", "phone"]);
        let guest = only(phone, &["ssh"], None);
        let limited = String::from_utf8(policy(&[phone], vec![guest])).unwrap();
        member.accept(limited.clone().into_bytes()).unwrap();
        let odd = limited.replace(r#"{"peer_id""#, r#"{"only_at_night":true,"peer_id""#);
        assert_ne!(odd, limited);
        assert!(member.accept(odd.into_bytes()).is_err());
    }

    /// Nobody answers a device that does not belong to the network any more. It has
    /// to know why from what it heard last.
    #[test]
    fn a_device_knows_that_its_time_in_a_network_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let [owner, own, other] = [1, 2, 3].map(peer);
        let member = store(dir.path(), Authority::Owner(owner));
        let over = || member.over(&own.text());
        assert_eq!(over(), None, "it has heard nothing yet");
        let hears = |devices: &[Id], end: Option<u64>| {
            let limits = end.map(|end| only(own, &["ssh"], Some(end)));
            let list = policy(devices, limits.into_iter().collect());
            member.accept(list).unwrap();
            over()
        };
        assert_eq!(hears(&[own, other], None), None);
        assert_eq!(hears(&[own, other], Some(now_secs() + 60)), None);
        assert_eq!(hears(&[own, other], Some(now_secs())), Some(EXPIRED));
        assert_eq!(hears(&[other], None), Some(REMOVED));
        // The owner never leaves its own network.
        let this = store(dir.path(), Authority::This);
        assert_eq!(this.over(&own.text()), None);
    }

    /// The library lets an app choose names that nobody could tell apart. The owner
    /// sees and sends what is left of them.
    #[test]
    fn an_owner_only_sends_names_that_others_accept() {
        for (name, others) in [
            ("laptop", "laptop"),
            ("J\u{f6}rg's \u{1f4bb}", "J\u{f6}rg's \u{1f4bb}"),
            ("a\"b\\c<b>", "a\"b\\c<b>"),
            ("exe\u{202e}gnp", "exegnp"),
            ("\u{feff} phone \u{200b}", "phone"),
            ("\u{200b}", "Device"),
        ] {
            assert_eq!(told(name.into()), others);
            assert!(is_device_name(others));
        }
        let dir = tempfile::tempdir().unwrap();
        let owner = store(dir.path(), Authority::This);
        let mut devices = [device(peer(2), "exe\u{202e}gnp")];
        owner.name_devices(&mut devices);
        assert_eq!(devices[0].name, "exegnp");

        // Its own name is saved next to the limits, and neither loses the other.
        assert_eq!(owner.own_name("any"), None);
        let files = vec!["files".into()];
        owner.record(peer(2), "guest", files, None).unwrap();
        owner.call_this("desk").unwrap();
        owner.rename(peer(2), "tablet").unwrap();
        assert!(owner.call_this("a\nb").is_err());
        let again = store(dir.path(), Authority::This);
        assert_eq!(again.own_name("any").as_deref(), Some("desk"));
        assert_eq!(again.list().unwrap()[0].name, "tablet");
        assert!(!again.permits(peer(2), "ssh"));
    }

    #[test]
    fn a_list_that_could_not_be_saved_counts_and_comes_again() {
        let dir = tempfile::tempdir().unwrap();
        let [owner, laptop, phone] = [1, 2, 3].map(peer);
        let member = store(dir.path(), Authority::Owner(owner));
        member.accept(policy(&[laptop, phone], vec![])).unwrap();
        assert!(!member.have().unwrap().is_empty());
        // The place for the next version is taken.
        let next = dir.path().join("owner-grants.next");
        fs::create_dir(&next).unwrap();
        let removed = policy(&[laptop], vec![]);
        assert!(member.accept(removed.clone()).is_err());
        assert!(member.permits(laptop, "ssh") && !member.permits(phone, "ssh"));
        assert_eq!(member.have().unwrap(), "", "it asks for the list again");
        fs::remove_dir(&next).unwrap();
        member.accept(removed).unwrap();
        assert!(!member.have().unwrap().is_empty());
        assert!(!store(dir.path(), Authority::Owner(owner)).permits(phone, "ssh"));
    }

    #[test]
    fn a_policy_is_checked_and_holds_the_largest_network() {
        let id = |n: u64| Id::from_bytes(n.to_be_bytes()).text();
        // JSON needs two bytes for each of these.
        let longest = || "\"".repeat(MAX_DEVICE_NAME);
        let read = |members: Vec<String>, grants: Vec<GrantPolicyEntry>| {
            let devices = members.into_iter().map(|id| (id, longest())).collect();
            Policy::read(Policy::new(Some(longest()), devices, grants).unwrap().data)
        };
        assert!(read(vec![id(1), id(2)], vec![]).is_ok());
        for members in [
            vec![id(2), id(1)],
            vec![id(1), id(1)],
            vec!["0123456789ABCDEF".into()],
            vec!["../../etc".into()],
        ] {
            assert!(read(members, vec![]).is_err());
        }
        let bad = |scope: &str| only(peer(1), &[scope], None);
        assert!(read(vec![], vec![bad("Not A Scope")]).is_err());
        assert!(read(vec![], vec![bad("ssh"), bad("files")]).is_err());

        let everyone: Vec<_> = (0..LIMIT as u64).map(id).collect();
        let scopes: Vec<_> = (0..MAX_SCOPES_PER_GRANT)
            .map(|n| format!("sync:{n:0>32}"))
            .collect();
        let limits = (0..MAX_GRANTS as u64).map(|n| GrantPolicyEntry {
            peer_id: id(n),
            allowed_services: Some(scopes.clone()),
            expires_at: Some(u64::MAX),
        });
        let full = read(everyone, limits.collect()).unwrap();
        assert!(
            full.data.len() as u64 <= MAX_POLICY_BYTES,
            "{}",
            full.data.len()
        );
        assert!(full.lists(&id(77)) && !full.lists(&id(LIMIT as u64)));
        let more = (0..=LIMIT as u64).map(id).collect();
        assert!(read(more, vec![]).is_err());
    }

    /// A connection ends with the right to it, however that ends.
    #[tokio::test]
    async fn an_open_connection_ends_with_the_right_to_it() {
        let limit = Duration::from_secs(30);
        let [owner, guest] = [1, 2].map(peer);
        let dir = tempfile::tempdir().unwrap();
        let member = store(dir.path(), Authority::Owner(owner));
        member
            .accept(policy(&[guest], vec![only(guest, &["ssh"], None)]))
            .unwrap();
        let early = tokio::time::timeout(4 * WATCH, member.ended(guest, "ssh")).await;
        assert!(early.is_err(), "nothing has changed");
        assert!(
            tokio::time::timeout(limit, member.ended(guest, "files"))
                .await
                .is_ok()
        );
        let (ended, ()) = tokio::join!(
            tokio::time::timeout(limit, member.ended(guest, "ssh")),
            async { member.accept(policy(&[], vec![])).unwrap() },
        );
        assert!(ended.is_ok(), "the owner has removed it");

        // Time runs out on the owner as well, even if it cannot remove the
        // guest because an invitation is open.
        let dir = tempfile::tempdir().unwrap();
        let owner = store(dir.path(), Authority::This);
        let ttl = Some(Duration::from_secs(1));
        owner.record(guest, "guest", vec![], ttl).unwrap();
        assert!(
            tokio::time::timeout(limit, owner.ended(guest, "ssh"))
                .await
                .is_ok()
        );
    }

    #[test]
    fn missed_devices_are_named_with_what_to_do() {
        let note = |names: &[&str]| {
            let names: Vec<_> = names.iter().map(|n| n.to_string()).collect();
            missed_note(&names)
        };
        assert_eq!(note(&[]), None);
        let one = note(&["laptop"]).unwrap();
        assert!(one.starts_with("laptop has not heard"), "{one}");
        assert!(
            one.contains("Run leynet up on this device until it has"),
            "{one}"
        );
        let many = note(&["a", "b", "c", "d"]).unwrap();
        assert!(many.starts_with("a, b and 2 more have not heard"), "{many}");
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

    /// An owner on this computer.
    pub(super) async fn owner(root: &Path) -> Result<Node> {
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        let home = Home::locate(Some(root.join("owner")))?;
        home.create(
            None,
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
        Ok(owner)
    }

    /// An owner and one device that has entered its code.
    async fn invited(
        root: &Path,
    ) -> Result<(Node, crate::node::Invitation, PendingApproval, LeyNet)> {
        let owner = owner(root).await?;
        let guest = LeyNet::builder()
            .identity(leynet_host::identity::Identity::generate()?)
            .namespace("leynet.cli")
            .storage(leynet_host::MemoryStorage::default())
            .build()
            .await?;
        let (invitation, code) = owner.invite().await?;
        let joining = guest.clone();
        tokio::spawn(async move { joining.pair(code).await });
        let pending = invitation.review().await?;
        Ok((owner, invitation, pending, guest))
    }

    fn limits() -> Limits {
        Limits::new(&["files".into()], Some("1h")).unwrap()
    }

    #[tokio::test]
    async fn a_guest_has_its_limits_from_the_moment_it_is_a_member() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, _invitation, pending, _guest) = invited(root.path()).await?;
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

        // The owner's word is not put together again for each question, but
        // every change counts at once.
        let word = || owner.grants.policy(&owner.net, Duration::ZERO);
        let (first, device) = (word()?, id.text());
        assert!(first.lists(&device) && Arc::ptr_eq(&first, &word()?));
        let only = vec!["proxy".into()];
        owner.grants.record(id, "guest", only.clone(), None)?;
        let next = word()?;
        let limits = next
            .limits(&device)
            .and_then(|l| l.allowed_services.clone());
        assert_eq!(limits, Some(only));
        assert!(next.digest != first.digest);
        // So does a new name, of the guest and of the owner itself.
        assert!(next.name(&device).is_some_and(|n| n.starts_with("Device")));
        owner
            .net
            .set_member(id, "tablet", crate::node::ACCESS)
            .await?;
        let renamed = word()?;
        assert_eq!(renamed.name(&device), Some("tablet"));
        owner.grants.call_this("desk")?;
        let named = word()?;
        assert_eq!(named.file.owner_name.as_deref(), Some("desk"));
        assert!(named.digest != renamed.digest && renamed.digest != next.digest);
        assert!(Arc::ptr_eq(&named, &word()?));
        owner.net.forget(id).await?;
        assert!(!word()?.lists(&device));
        owner.close().await;
        Ok(())
    }

    /// Members ask all the time, also while the owner changes limits and names.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn questions_and_changes_never_wait_for_each_other() -> Result<()> {
        let root = tempfile::tempdir()?;
        let owner = Arc::new(owner(root.path()).await?);
        let device = leynet_host::identity::Identity::generate()?.id;
        let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (done, finished) = std::sync::mpsc::channel();
        let mut all = Vec::new();
        for n in 0..4 {
            let (owner, over, done) = (owner.clone(), over.clone(), done.clone());
            all.push(std::thread::spawn(move || {
                // Two of them ask, one changes limits, and one names.
                let work = || -> Result<()> {
                    for round in 0..200 {
                        match n {
                            0 => {
                                let only = vec![format!("svc-{}", round % 7)];
                                owner.grants.record(device, "guest", only, None)?;
                            }
                            1 => owner.grants.call_this(&format!("desk {}", round % 5))?,
                            _ => {
                                while !over.load(Ordering::Relaxed) {
                                    owner.grants.policy(&owner.net, FRESH)?;
                                }
                                break;
                            }
                        }
                    }
                    Ok(())
                };
                let _ = done.send((n, work()));
            }));
        }
        for left in (0..4).rev() {
            let (_, result) = finished
                .recv_timeout(Duration::from_secs(60))
                .map_err(|_| "They wait for each other.")?;
            result?;
            // The two that ask only end after the others.
            over.store(left <= 2, Ordering::Relaxed);
        }
        for thread in all {
            thread.join().map_err(|_| Error::State)?;
        }
        // Whoever asks next hears of the last change, however young the answer is.
        owner.grants.policy(&owner.net, FRESH)?;
        owner.grants.call_this("the last name")?;
        let word = owner.grants.policy(&owner.net, Duration::from_secs(3600))?;
        assert_eq!(word.file.owner_name.as_deref(), Some("the last name"));
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_guest_leaves_no_limits_and_old_ones_do_not_linger() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, _invitation, pending, _guest) = invited(root.path()).await?;
        let id = pending.enrollment().peer;
        drop(_invitation);
        let _next = owner.invite().await?;
        assert!(admit(&owner, pending, None, limits()).await.is_err());
        assert!(owner.grants.list()?.is_empty());
        owner.close().await;

        let root = tempfile::tempdir()?;
        let (owner, _invitation, pending, _guest) = invited(root.path()).await?;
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
    async fn until(mut ready: impl FnMut() -> bool) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(60);
        while !ready() {
            if Instant::now() >= end {
                return Err(Error::Expired.into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }

    /// A member of the network of `owner`, with its own folder.
    async fn joined(owner: &Node, root: &Path, name: &str, limits: Limits) -> Result<Node> {
        let home = Home::locate(Some(root.join(name)))?;
        home.create_member(Some(String::new()), None, false, false)?;
        let member = Node::open(&home).await?;
        let (invitation, code) = owner.invite().await?;
        let net = member.net.clone();
        let joining = tokio::spawn(async move { net.pair(code).await });
        let pending = invitation.review().await?;
        admit(owner, pending, Some(name.into()), limits).await?;
        joining.await.map_err(|_| Error::State)??;
        Ok(member)
    }

    /// Every process of the owner tells the others what it has changed. The
    /// owner may be gone right after that.
    #[tokio::test(flavor = "multi_thread")]
    async fn members_hear_of_a_change_before_the_owner_leaves() -> Result<()> {
        let root = tempfile::tempdir()?;
        let owner = owner(root.path()).await?;
        let limit = Duration::from_secs(60);
        let laptop = joined(&owner, root.path(), "laptop", Limits::default()).await?;
        assert!(laptop.grants.wait_informed(limit).await);
        let guest = joined(&owner, root.path(), "guest", limits()).await?;
        let id = |node: &Node| Ok::<_, Failure>(Id::parse(&node.snapshot()?.id)?);
        let (laptop_id, guest_id) = (id(&laptop)?, id(&guest)?);
        // A busy computer can need more than one try.
        let told = async {
            while !before_leaving(&owner).await?.is_empty() {}
            Ok::<_, Failure>(())
        };
        tokio::time::timeout(limit, told)
            .await
            .map_err(|_| Error::Expired)??;
        // They have it, and only have to look.
        until(|| {
            // It never has more than its limits, also not at first.
            assert!(!laptop.grants.permits(guest_id, "proxy"));
            laptop.grants.permits(guest_id, "files") && guest.grants.permits(laptop_id, "proxy")
        })
        .await?;

        // A device that is away is named, so that somebody can do something.
        guest.close().await;
        let away = |d: &leynet_host::mesh::Status| d.name == "guest" && !d.online;
        until(|| owner.devices().is_ok_and(|all| all.iter().any(away))).await?;
        owner.net.revoke(laptop_id).await?;
        assert_eq!(before_leaving(&owner).await?, ["guest"]);

        owner.close().await;
        laptop.close().await;
        Ok(())
    }

    /// The owner has one invitation at a time, and only the command that made it
    /// may take it back.
    #[tokio::test(flavor = "multi_thread")]
    async fn nobody_else_can_take_an_invitation_back() -> Result<()> {
        let root = tempfile::tempdir()?;
        let owner = owner(root.path()).await?;
        let (first, code) = owner.invite().await?;
        let Err(refused) = owner.invite().await else {
            panic!("two invitations at once")
        };
        assert!(refused.to_string().contains("still waiting"), "{refused}");

        // The first one still works, for exactly the device that has its code.
        let home = Home::locate(Some(root.path().join("laptop")))?;
        home.create_member(Some(String::new()), None, false, false)?;
        let laptop = Node::open(&home).await?;
        let (net, waiting) = (laptop.net.clone(), first.watch());
        let joining = tokio::spawn(async move { net.pair(code).await });
        let pending = first.review().await?;
        admit(&owner, pending, Some("laptop".into()), Limits::default()).await?;
        joining.await.map_err(|_| Error::State)??;

        // Once it is gone there is room for the next one, and what is left of the
        // first one cannot withdraw that.
        drop(first);
        let (second, _) = owner.invite().await?;
        assert!(waiting.upgrade().is_none());
        let withdrawn = second.watch().upgrade().ok_or(Error::State)?;
        let (result, ()) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(60), second.review()),
            withdrawn.withdraw(),
        );
        let result = result.map_err(|_| Error::Expired)?;
        assert!(result.is_err_and(|e| e.to_string().contains("withdrawn")));
        laptop.close().await;
        owner.close().await;
        Ok(())
    }
}

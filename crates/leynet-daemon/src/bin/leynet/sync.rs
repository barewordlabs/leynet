//! Bidirectional, conflict-safe encrypted folder synchronization (`leynet up --sync`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use leynet_host::{Error, Peer, Request, Responses, ServiceClient, identity::Id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::node::Node;
use crate::transfers::{MAX_FOLDER_DEPTH, file_name, folder_segments};
use crate::{Failure, Result};

const STATE_FILE: &str = ".leynet-sync.json";
const STATE_VERSION: u32 = 1;
const PROTOCOL_VERSION: u32 = 1;
const TEMP_PREFIX: &str = ".leynet-sync-";
const TEMP_SUFFIX: &str = ".tmp";

const MAX_DEPTH: usize = MAX_FOLDER_DEPTH;
const MAX_FILES: usize = 1_024;
const MAX_TOMBSTONES: usize = 1_024;
const MAX_MANIFEST_ENTRIES: usize = MAX_FILES + MAX_TOMBSTONES;
const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 4 * 1024;
const MAX_MANIFEST_BYTES: usize = 768 * 1024;
// Room for every entry with the longest path and a full clock.
const MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VCLOCK_PEERS: usize = 64;
const MAX_REL_PATH_LEN: usize = 441;
const CHUNK_SIZE: usize = 32 * 1024;
const RACY_CLEAN_SECS: u64 = 2;

const SYNC_INTERVAL: Duration = Duration::from_millis(600);
const SUPERVISOR_INTERVAL: Duration = Duration::from_millis(500);
const SCAN_COALESCE: Duration = Duration::from_millis(200);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// Longest silence in an answer that has not ended. A change of path can lose
/// an answer, and asking again is quick.
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes per second that a connection must manage on average.
const SLOWEST: u64 = 8 * 1024;
/// Bytes per second to spend on asking for a list that has not changed.
const POLL_RATE: u64 = 32 * 1024;
const PEER_BACKOFF_INITIAL: Duration = Duration::from_secs(2);
const PEER_BACKOFF_MAX: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncSpec {
    name: String,
    dir: PathBuf,
}

impl SyncSpec {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl FromStr for SyncSpec {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, String> {
        let (name, dir) = text.split_once('=').ok_or("use NAME=DIR")?;
        if !(1..=32).contains(&name.len())
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("use lowercase letters, digits and - in the sync name".into());
        }
        if dir.is_empty() {
            return Err("use NAME=DIR".into());
        }
        Ok(Self {
            name: name.to_owned(),
            dir: PathBuf::from(dir),
        })
    }
}

type VersionClock = BTreeMap<String, u64>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncEntry {
    sha256: String,
    size: u64,
    mtime_ms: u64,
    deleted: bool,
    version: VersionClock,
    origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskStamp {
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRecord {
    entry: SyncEntry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disk: Option<DiskStamp>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedState {
    format_version: u32,
    entries: BTreeMap<String, LocalRecord>,
}

impl PersistedState {
    fn new() -> Self {
        Self {
            format_version: STATE_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "op", deny_unknown_fields)]
enum SyncRequest {
    Manifest,
    Fetch {
        rel_path: String,
        expected_sha256: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestResponse {
    version: u32,
    device_id: String,
    entries: BTreeMap<String, SyncEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", deny_unknown_fields)]
enum FetchHeader {
    Ok { size: u64, sha256: String },
    NotFound,
    Changed,
    Refused { reason: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClockOrder {
    Equal,
    LocalDominates,
    RemoteDominates,
    Concurrent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReconcileAction {
    AdoptMetadata {
        rel_path: String,
        entry: SyncEntry,
    },
    PullFile {
        rel_path: String,
        entry: SyncEntry,
        expected_local_sha256: Option<String>,
    },
    ApplyDelete {
        rel_path: String,
        entry: SyncEntry,
        expected_local_sha256: Option<String>,
    },
    ConflictLocalLoses {
        rel_path: String,
        winner: SyncEntry,
        loser: SyncEntry,
        conflict_rel: String,
        conflict_entry: SyncEntry,
    },
    ConflictLocalWins {
        rel_path: String,
        winner: SyncEntry,
        loser: SyncEntry,
        conflict_rel: String,
        conflict_entry: SyncEntry,
    },
}

#[derive(Debug)]
struct ScannedFile {
    sha256: String,
    disk: DiskStamp,
    mtime_ms: u64,
}

#[derive(Debug, Default)]
struct ScanResult {
    files: BTreeMap<String, ScannedFile>,
    skipped_paths: BTreeSet<String>,
    warnings: Vec<String>,
    hit_file_limit: bool,
    had_dir_error: bool,
    /// Records that a peer changed while the folder was being read.
    raced: BTreeSet<String>,
}

enum FetchOutcome {
    Fetched(TempFileGuard),
    RetryLater,
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn persist(mut self, dest: &Path) -> std::io::Result<()> {
        // A private file stays private when a peer's version replaces it.
        #[cfg(unix)]
        if let Ok(meta) = dest.symlink_metadata()
            && meta.is_file()
        {
            fs::set_permissions(&self.path, meta.permissions())?;
        }
        fs::rename(&self.path, dest)?;
        self.armed = false;
        #[cfg(unix)]
        if let Some(parent) = dest.parent()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct FolderSync {
    name: String,
    root: PathBuf,
    own_id: String,
    state: tokio::sync::Mutex<PersistedState>,
    scan_gate: tokio::sync::Mutex<Option<Instant>>,
    warned: std::sync::Mutex<BTreeSet<String>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn disk_stamp(meta: &fs::Metadata) -> (DiskStamp, u64) {
    let dur = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    let mtime_secs = dur.as_secs();
    let mtime_nanos = dur.subsec_nanos();
    let mtime_ms = dur.as_millis().min(u64::MAX as u128) as u64;
    (
        DiskStamp {
            size: meta.len(),
            mtime_secs,
            mtime_nanos,
        },
        mtime_ms,
    )
}

fn sanitize_label(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(120).collect()
}

fn service_name(device_id: &str, sync_name: &str) -> String {
    format!("leynet.sync.v1.{device_id}.{sync_name}")
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_sha256(s: &str) -> bool {
    is_lower_hex(s, 64)
}

fn is_valid_device_id(s: &str) -> bool {
    is_lower_hex(s, 16)
}

/// Validate a slash-separated relative path strictly inside a synced folder.
/// Uses `transfers::folder_segments` and `transfers::file_name` so hidden files,
/// traversal, Windows reserved names, control characters, and bidi overrides are rejected.
fn validate_rel_path(rel: &str) -> Option<(Option<Vec<&str>>, &str)> {
    if rel.is_empty()
        || rel.len() > MAX_REL_PATH_LEN
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
    {
        return None;
    }
    match rel.rsplit_once('/') {
        Some((folder, name)) => {
            let segments = folder_segments(folder)?;
            let name = file_name(name)?;
            Some((Some(segments), name))
        }
        None => {
            let name = file_name(rel)?;
            Some((None, name))
        }
    }
}

fn validate_entry(rel_path: &str, entry: &SyncEntry) -> bool {
    if validate_rel_path(rel_path).is_none() {
        return false;
    }
    if !is_valid_sha256(&entry.sha256) || !is_valid_device_id(&entry.origin) {
        return false;
    }
    if entry.size > MAX_FILE_SIZE || (entry.deleted && entry.size != 0) {
        return false;
    }
    if entry.version.is_empty() || entry.version.len() > MAX_VCLOCK_PEERS {
        return false;
    }
    entry
        .version
        .iter()
        .all(|(peer, &seq)| is_valid_device_id(peer) && seq > 0)
}

fn compare_clocks(local: &VersionClock, remote: &VersionClock) -> ClockOrder {
    let mut local_gt = false;
    let mut remote_gt = false;
    for (k, &lv) in local {
        let rv = remote.get(k).copied().unwrap_or(0);
        if lv > rv {
            local_gt = true;
        } else if rv > lv {
            remote_gt = true;
        }
    }
    for (k, &rv) in remote {
        if !local.contains_key(k) && rv > 0 {
            remote_gt = true;
        }
    }
    match (local_gt, remote_gt) {
        (false, false) => ClockOrder::Equal,
        (true, false) => ClockOrder::LocalDominates,
        (false, true) => ClockOrder::RemoteDominates,
        (true, true) => ClockOrder::Concurrent,
    }
}

fn merge_clocks(a: &VersionClock, b: &VersionClock) -> VersionClock {
    let mut merged = a.clone();
    for (k, &v) in b {
        let slot = merged.entry(k.clone()).or_insert(0);
        if v > *slot {
            *slot = v;
        }
    }
    merged
}

fn bump_clock(clock: &VersionClock, own_id: &str) -> VersionClock {
    let mut next = clock.clone();
    let seq = next.entry(own_id.to_owned()).or_insert(0);
    *seq = seq.saturating_add(1).max(1);
    next
}

/// Deterministic total order for resolving concurrent live edits.
/// Newer mtime wins; ties break deterministically by device ID, then SHA-256.
fn remote_wins_conflict(local: &SyncEntry, remote: &SyncEntry) -> bool {
    (
        remote.mtime_ms,
        remote.origin.as_str(),
        remote.sha256.as_str(),
    ) > (local.mtime_ms, local.origin.as_str(), local.sha256.as_str())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

fn build_conflict_name(base_name: &str, suffix: &str) -> Option<String> {
    let (raw_stem, raw_ext) = match base_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, format!(".{ext}")),
        _ => (base_name, String::new()),
    };
    const MAX_NAME: usize = 200;
    let ext = if suffix.len() + raw_ext.len() >= MAX_NAME {
        let room = MAX_NAME.saturating_sub(suffix.len() + 1);
        truncate_utf8(&raw_ext, room)
            .trim_end_matches(['.', ' '])
            .to_owned()
    } else {
        raw_ext
    };
    let stem_room = MAX_NAME.saturating_sub(suffix.len() + ext.len());
    let mut stem = truncate_utf8(raw_stem, stem_room)
        .trim_end_matches(['.', ' '])
        .to_owned();
    if stem.is_empty() {
        stem = "file".to_owned();
    }
    let candidate = format!("{stem}{suffix}{ext}");
    file_name(&candidate).map(str::to_owned)
}

/// Generate a deterministic conflict copy path `<stem>.conflict-<short_peer>-<ts><ext>`
/// in the same directory as `rel_path`. Appends a short hash suffix only if the base name
/// already exists with different contents.
fn conflict_rel_path(
    rel_path: &str,
    loser: &SyncEntry,
    existing: &BTreeMap<String, LocalRecord>,
) -> Option<String> {
    let (dir, base_name) = match rel_path.rsplit_once('/') {
        Some((d, f)) => (Some(d), f),
        None => (None, rel_path),
    };
    let short_peer = loser.origin.get(..8).unwrap_or(&loser.origin);
    let ts_secs = loser.mtime_ms / 1000;
    let base_suffix = format!(".conflict-{short_peer}-{ts_secs}");
    let make_rel = |suffix: &str| -> Option<String> {
        let name = build_conflict_name(base_name, suffix)?;
        let joined = match dir {
            Some(d) => format!("{d}/{name}"),
            None => name,
        };
        validate_rel_path(&joined)?;
        Some(joined)
    };
    let primary = make_rel(&base_suffix)?;
    match existing.get(&primary) {
        Some(rec) if !rec.entry.deleted && rec.entry.sha256 != loser.sha256 => {
            let short_hash = loser.sha256.get(..6).unwrap_or(&loser.sha256);
            make_rel(&format!("{base_suffix}-{short_hash}"))
        }
        _ => Some(primary),
    }
}

fn make_conflict_entry(loser: &SyncEntry) -> SyncEntry {
    let mut version = VersionClock::new();
    version.insert(loser.origin.clone(), 1);
    SyncEntry {
        sha256: loser.sha256.clone(),
        size: loser.size,
        mtime_ms: loser.mtime_ms,
        deleted: false,
        version,
        origin: loser.origin.clone(),
    }
}

fn prune_tombstones(entries: &mut BTreeMap<String, LocalRecord>) {
    let mut tombstones: Vec<(u64, String)> = entries
        .iter()
        .filter(|(_, rec)| rec.entry.deleted)
        .map(|(path, rec)| (rec.entry.mtime_ms, path.clone()))
        .collect();
    // Peers and a restart refuse a longer list.
    let live = entries.len() - tombstones.len();
    let room = MAX_MANIFEST_ENTRIES
        .saturating_sub(live)
        .min(MAX_TOMBSTONES);
    if tombstones.len() <= room {
        return;
    }
    tombstones.sort();
    let excess = tombstones.len() - room;
    for (_, path) in tombstones.into_iter().take(excess) {
        entries.remove(&path);
    }
}

fn path_is_skipped(rel_path: &str, skipped: &BTreeSet<String>) -> bool {
    if skipped.contains(rel_path) {
        return true;
    }
    let mut cur = rel_path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if skipped.contains(parent) {
            return true;
        }
        cur = parent;
    }
    false
}

fn apply_local_scan(
    state: &mut PersistedState,
    own_id: &str,
    scan: ScanResult,
    now_ms: u64,
) -> bool {
    let mut changed = false;
    let mut live = state.entries.values().filter(|r| !r.entry.deleted).count();

    for (rel_path, scanned) in &scan.files {
        if scan.raced.contains(rel_path) {
            continue;
        }
        let known = state.entries.get(rel_path);
        if known.is_none_or(|rec| rec.entry.deleted) {
            if live >= MAX_FILES {
                continue;
            }
            live += 1;
        }
        match state.entries.get_mut(rel_path) {
            Some(rec) if !rec.entry.deleted && rec.entry.sha256 == scanned.sha256 => {
                if rec.disk.as_ref() != Some(&scanned.disk) {
                    rec.disk = Some(scanned.disk.clone());
                    changed = true;
                }
            }
            Some(rec) => {
                let next_ver = bump_clock(&rec.entry.version, own_id);
                rec.entry = SyncEntry {
                    sha256: scanned.sha256.clone(),
                    size: scanned.disk.size,
                    mtime_ms: scanned.mtime_ms,
                    deleted: false,
                    version: next_ver,
                    origin: own_id.to_owned(),
                };
                rec.disk = Some(scanned.disk.clone());
                changed = true;
            }
            None => {
                let mut version = VersionClock::new();
                version.insert(own_id.to_owned(), 1);
                state.entries.insert(
                    rel_path.clone(),
                    LocalRecord {
                        entry: SyncEntry {
                            sha256: scanned.sha256.clone(),
                            size: scanned.disk.size,
                            mtime_ms: scanned.mtime_ms,
                            deleted: false,
                            version,
                            origin: own_id.to_owned(),
                        },
                        disk: Some(scanned.disk.clone()),
                    },
                );
                changed = true;
            }
        }
    }

    // Only turn missing files into tombstones when the scan was complete for that path.
    if !scan.hit_file_limit && !scan.had_dir_error {
        let disappeared: Vec<String> = state
            .entries
            .iter()
            .filter(|(rel_path, rec)| {
                !rec.entry.deleted
                    && !scan.raced.contains(rel_path.as_str())
                    && !scan.files.contains_key(rel_path.as_str())
                    && !path_is_skipped(rel_path, &scan.skipped_paths)
            })
            .map(|(rel_path, _)| rel_path.clone())
            .collect();
        for rel_path in disappeared {
            if let Some(rec) = state.entries.get_mut(&rel_path) {
                let next_ver = bump_clock(&rec.entry.version, own_id);
                rec.entry = SyncEntry {
                    sha256: rec.entry.sha256.clone(),
                    size: 0,
                    mtime_ms: now_ms,
                    deleted: true,
                    version: next_ver,
                    origin: own_id.to_owned(),
                };
                rec.disk = None;
                changed = true;
            }
        }
    }

    if changed {
        prune_tombstones(&mut state.entries);
    }
    changed
}

fn plan_reconcile(
    local_entries: &BTreeMap<String, LocalRecord>,
    remote_entries: &BTreeMap<String, SyncEntry>,
) -> Vec<ReconcileAction> {
    let mut new_pulls = Vec::new();
    let mut conflicts = Vec::new();
    let mut updates = Vec::new();
    let mut metadata = Vec::new();
    let mut deletes = Vec::new();

    let mut live_count = local_entries.values().filter(|r| !r.entry.deleted).count();

    for (rel_path, remote) in remote_entries {
        if !validate_entry(rel_path, remote) {
            continue;
        }
        match local_entries.get(rel_path) {
            None => {
                if remote.deleted {
                    deletes.push(ReconcileAction::ApplyDelete {
                        rel_path: rel_path.clone(),
                        entry: remote.clone(),
                        expected_local_sha256: None,
                    });
                } else if live_count < MAX_FILES {
                    live_count += 1;
                    new_pulls.push(ReconcileAction::PullFile {
                        rel_path: rel_path.clone(),
                        entry: remote.clone(),
                        expected_local_sha256: None,
                    });
                }
            }
            Some(local_rec) => {
                let local = &local_rec.entry;
                match compare_clocks(&local.version, &remote.version) {
                    ClockOrder::Equal | ClockOrder::LocalDominates => {}
                    ClockOrder::RemoteDominates => match (local.deleted, remote.deleted) {
                        (true, true) => {
                            metadata.push(ReconcileAction::AdoptMetadata {
                                rel_path: rel_path.clone(),
                                entry: remote.clone(),
                            });
                        }
                        (false, false) if local.sha256 == remote.sha256 => {
                            metadata.push(ReconcileAction::AdoptMetadata {
                                rel_path: rel_path.clone(),
                                entry: remote.clone(),
                            });
                        }
                        (false, false) => {
                            updates.push(ReconcileAction::PullFile {
                                rel_path: rel_path.clone(),
                                entry: remote.clone(),
                                expected_local_sha256: Some(local.sha256.clone()),
                            });
                        }
                        (true, false) => {
                            if live_count < MAX_FILES {
                                live_count += 1;
                                new_pulls.push(ReconcileAction::PullFile {
                                    rel_path: rel_path.clone(),
                                    entry: remote.clone(),
                                    expected_local_sha256: None,
                                });
                            }
                        }
                        (false, true) => {
                            deletes.push(ReconcileAction::ApplyDelete {
                                rel_path: rel_path.clone(),
                                entry: remote.clone(),
                                expected_local_sha256: Some(local.sha256.clone()),
                            });
                        }
                    },
                    ClockOrder::Concurrent => {
                        let merged = merge_clocks(&local.version, &remote.version);
                        match (local.deleted, remote.deleted) {
                            (true, true) => {
                                let winner = if remote_wins_conflict(local, remote) {
                                    remote
                                } else {
                                    local
                                };
                                let mut entry = winner.clone();
                                entry.version = merged;
                                metadata.push(ReconcileAction::AdoptMetadata {
                                    rel_path: rel_path.clone(),
                                    entry,
                                });
                            }
                            // Concurrent edit vs delete: live edit ALWAYS wins (zero data loss).
                            (false, true) => {
                                let mut entry = local.clone();
                                entry.version = merged;
                                metadata.push(ReconcileAction::AdoptMetadata {
                                    rel_path: rel_path.clone(),
                                    entry,
                                });
                            }
                            (true, false) => {
                                if live_count < MAX_FILES {
                                    live_count += 1;
                                    let mut entry = remote.clone();
                                    entry.version = merged;
                                    new_pulls.push(ReconcileAction::PullFile {
                                        rel_path: rel_path.clone(),
                                        entry,
                                        expected_local_sha256: None,
                                    });
                                }
                            }
                            // Concurrent live edits with identical content: merge clocks cleanly.
                            (false, false) if local.sha256 == remote.sha256 => {
                                let winner = if remote_wins_conflict(local, remote) {
                                    remote
                                } else {
                                    local
                                };
                                let mut entry = winner.clone();
                                entry.version = merged;
                                metadata.push(ReconcileAction::AdoptMetadata {
                                    rel_path: rel_path.clone(),
                                    entry,
                                });
                            }
                            // True concurrent divergent live edits: keep deterministic winner at
                            // original path and preserve loser as a conflict copy.
                            (false, false) if live_count < MAX_MANIFEST_ENTRIES => {
                                live_count += 1;
                                if remote_wins_conflict(local, remote) {
                                    if let Some(conflict_rel) =
                                        conflict_rel_path(rel_path, local, local_entries)
                                    {
                                        let mut winner = remote.clone();
                                        winner.version = merged;
                                        let conflict_entry = make_conflict_entry(local);
                                        conflicts.push(ReconcileAction::ConflictLocalLoses {
                                            rel_path: rel_path.clone(),
                                            winner,
                                            loser: local.clone(),
                                            conflict_rel,
                                            conflict_entry,
                                        });
                                    }
                                } else if let Some(conflict_rel) =
                                    conflict_rel_path(rel_path, remote, local_entries)
                                {
                                    let mut winner = local.clone();
                                    winner.version = merged;
                                    let conflict_entry = make_conflict_entry(remote);
                                    conflicts.push(ReconcileAction::ConflictLocalWins {
                                        rel_path: rel_path.clone(),
                                        winner,
                                        loser: remote.clone(),
                                        conflict_rel,
                                        conflict_entry,
                                    });
                                }
                            }
                            (false, false) => {}
                        }
                    }
                }
            }
        }
    }

    // Apply deletions that match a new pull case-insensitively BEFORE the pull so
    // case-only renames (e.g. `Readme.md` -> `README.md`) succeed cleanly on
    // case-insensitive filesystems (macOS APFS, Windows NTFS).
    let pulled_lower: BTreeSet<String> = new_pulls
        .iter()
        .filter_map(|action| match action {
            ReconcileAction::PullFile { rel_path, .. } => Some(rel_path.to_lowercase()),
            _ => None,
        })
        .collect();
    let (mut rename_deletes, mut other_deletes) = (Vec::new(), Vec::new());
    for action in deletes {
        let matches_pull = matches!(
            &action,
            ReconcileAction::ApplyDelete { rel_path, .. }
                if pulled_lower.contains(&rel_path.to_lowercase())
        );
        if matches_pull {
            rename_deletes.push(action);
        } else {
            other_deletes.push(action);
        }
    }

    let mut actions = Vec::with_capacity(
        rename_deletes.len()
            + new_pulls.len()
            + conflicts.len()
            + updates.len()
            + metadata.len()
            + other_deletes.len(),
    );
    actions.extend(rename_deletes);
    actions.extend(new_pulls);
    actions.extend(conflicts);
    actions.extend(updates);
    actions.extend(metadata);
    actions.extend(other_deletes);
    actions
}

// ---------------------------------------------------------------------------
// Symlink-safe, canonical-root filesystem helpers
// ---------------------------------------------------------------------------

fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn init_sync_root(dir: &Path) -> Result<PathBuf> {
    match dir.symlink_metadata() {
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(Failure::Message(format!(
                    "Sync path {} must be a real directory, not a file or symlink.",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    let root = fs::canonicalize(dir)?;
    let meta = root.symlink_metadata()?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return Err(Failure::Message(format!(
            "Sync path {} is not a real directory.",
            root.display()
        )));
    }
    Ok(root)
}

fn verify_root_unchanged(root: &Path) -> Result<()> {
    let canon = fs::canonicalize(root)?;
    if canon != root {
        return Err("A synced folder moved on disk. Restart leynet up.".into());
    }
    let meta = root.symlink_metadata()?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return Err("A synced folder is no longer a directory.".into());
    }
    Ok(())
}

fn open_nofollow_read(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NOFOLLOW);
    opts.open(path)
}

/// Return `true` only if `dir` literally contains an entry with exact filename `expected_name`.
/// Prevents case-insensitive filesystems (macOS APFS / Windows NTFS) from resolving a
/// differently-cased sibling as the target path.
fn dir_has_exact_entry(dir: &Path, expected_name: &str) -> Result<bool> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let expected = std::ffi::OsStr::new(expected_name);
    for entry in entries {
        let entry = entry?;
        if entry.file_name() == expected {
            return Ok(true);
        }
    }
    Ok(false)
}

fn safe_resolve_existing_file(
    root: &Path,
    rel_path: &str,
) -> Result<Option<(PathBuf, File, fs::Metadata)>> {
    verify_root_unchanged(root)?;
    let (segments, name) =
        validate_rel_path(rel_path).ok_or("Refused unsafe relative sync path.")?;
    let mut cur = root.to_path_buf();
    if let Some(segments) = segments {
        for seg in segments {
            if !dir_has_exact_entry(&cur, seg)? {
                return Ok(None);
            }
            cur.push(seg);
            match cur.symlink_metadata() {
                Ok(meta) => {
                    if is_link_or_reparse(&meta) || !meta.is_dir() {
                        return Err("Refused symlink or non-directory in sync path.".into());
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }
    if !dir_has_exact_entry(&cur, name)? {
        return Ok(None);
    }
    cur.push(name);
    match cur.symlink_metadata() {
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_file() {
                return Err("Refused symlink or non-regular file in sync path.".into());
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let canon = fs::canonicalize(&cur)?;
    if canon != cur || !canon.starts_with(root) {
        return Err("Sync file escaped its canonical root.".into());
    }
    let file = match open_nofollow_read(&canon) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err("Refused non-regular file in sync path.".into());
    }
    Ok(Some((canon, file, meta)))
}

fn safe_ensure_parent_dir(root: &Path, rel_path: &str) -> Result<(PathBuf, String)> {
    verify_root_unchanged(root)?;
    let (segments, name) =
        validate_rel_path(rel_path).ok_or("Refused unsafe relative sync path.")?;
    let mut cur = root.to_path_buf();
    if let Some(segments) = segments {
        for seg in segments {
            cur.push(seg);
            match cur.symlink_metadata() {
                Ok(meta) => {
                    if is_link_or_reparse(&meta) || !meta.is_dir() {
                        return Err("A file or symlink blocks a synced subfolder.".into());
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    let canon = fs::canonicalize(&cur)?;
    if canon != cur || !canon.starts_with(root) {
        return Err("Synced destination folder escaped its root.".into());
    }
    Ok((canon, name.to_owned()))
}

fn ensure_dest_not_symlink_or_dir(dest: &Path) -> Result<()> {
    match dest.symlink_metadata() {
        Ok(meta) if is_link_or_reparse(&meta) || !meta.is_file() => {
            Err("A symlink or directory blocks the sync destination.".into())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn create_temp_in_dir(parent: &Path) -> Result<(TempFileGuard, File)> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|_| Error::Entropy)?;
    let name = format!("{TEMP_PREFIX}{}{TEMP_SUFFIX}", hex::encode(raw));
    let path = parent.join(name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NOFOLLOW);
    let file = opts.open(&path)?;
    Ok((TempFileGuard::new(path), file))
}

fn hash_file_bounded(file: &mut File) -> Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK_SIZE];
    let mut total = 0u64;
    let mut limited = file.take(MAX_FILE_SIZE.saturating_add(1));
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_FILE_SIZE {
            return Err("Synced file exceeds the 64 MiB limit.".into());
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn copy_file_to_temp_verifying(
    src: &mut File,
    parent: &Path,
    expected_sha256: &str,
) -> Result<Option<TempFileGuard>> {
    let (guard, mut dst) = create_temp_in_dir(parent)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK_SIZE];
    let mut total = 0u64;
    let mut limited = src.take(MAX_FILE_SIZE.saturating_add(1));
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_FILE_SIZE {
            return Ok(None);
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    #[cfg(unix)]
    dst.set_permissions(src.metadata()?.permissions())?;
    dst.sync_all()?;
    drop(dst);
    let digest = hex::encode(hasher.finalize());
    if digest == expected_sha256 {
        Ok(Some(guard))
    } else {
        Ok(None)
    }
}

fn disk_matches_expected(
    root: &Path,
    rel_path: &str,
    expected_sha256: &str,
    cached_stamp: Option<&DiskStamp>,
    always_hash: bool,
) -> Result<bool> {
    let Some((_, mut file, meta)) = safe_resolve_existing_file(root, rel_path)? else {
        return Ok(false);
    };
    if meta.len() > MAX_FILE_SIZE {
        return Ok(false);
    }
    let (stamp, _) = disk_stamp(&meta);
    if !always_hash
        && cached_stamp == Some(&stamp)
        && now_secs().saturating_sub(stamp.mtime_secs) > RACY_CLEAN_SECS
    {
        return Ok(true);
    }
    let (digest, len) = hash_file_bounded(&mut file)?;
    Ok(len == meta.len() && digest == expected_sha256)
}

fn disk_is_absent(root: &Path, rel_path: &str) -> Result<bool> {
    verify_root_unchanged(root)?;
    let (segments, name) =
        validate_rel_path(rel_path).ok_or("Refused unsafe relative sync path.")?;
    let mut cur = root.to_path_buf();
    if let Some(segments) = segments {
        for seg in segments {
            if !dir_has_exact_entry(&cur, seg)? {
                return Ok(true);
            }
            cur.push(seg);
            match cur.symlink_metadata() {
                Ok(meta) if !is_link_or_reparse(&meta) && meta.is_dir() => {}
                Ok(_) => return Err("A file or symlink blocks a synced subfolder.".into()),
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(true),
                Err(e) => return Err(e.into()),
            }
        }
    }
    if !dir_has_exact_entry(&cur, name)? {
        return Ok(true);
    }
    cur.push(name);
    match cur.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
        Ok(_) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn prune_empty_parents(root: &Path, file_path: &Path) {
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        let Ok(meta) = dir.symlink_metadata() else {
            break;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        cur = dir.parent();
    }
}

fn cleanup_stale_temps(root: &Path) {
    fn walk(dir: &Path, depth: usize) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if ft.is_file() && name_str.starts_with(TEMP_PREFIX) && name_str.ends_with(TEMP_SUFFIX)
            {
                let _ = fs::remove_file(entry.path());
            } else if ft.is_dir() && depth < MAX_DEPTH && file_name(name_str).is_some() {
                walk(&entry.path(), depth + 1);
            }
        }
    }
    walk(root, 0);
}

fn check_state_file_safe(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(meta) if is_link_or_reparse(&meta) || !meta.is_file() => {
            Err("Sync state file is a symlink or directory.".into())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn load_state(root: &Path) -> Result<PersistedState> {
    verify_root_unchanged(root)?;
    let path = root.join(STATE_FILE);
    check_state_file_safe(&path)?;
    let file = match open_nofollow_read(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(PersistedState::new()),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_STATE_FILE_BYTES {
        return Err("Sync state file is invalid or too large.".into());
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_STATE_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err("Sync state file is too large.".into());
    }
    let mut state: PersistedState = serde_json::from_slice(&data)?;
    if state.format_version != STATE_VERSION {
        return Err("Unsupported version of .leynet-sync.json.".into());
    }
    if state.entries.len() > MAX_MANIFEST_ENTRIES {
        return Err("Sync state file exceeds maximum entry count.".into());
    }
    state
        .entries
        .retain(|rel, rec| validate_entry(rel, &rec.entry));
    Ok(state)
}

fn save_state(root: &Path, state: &PersistedState) -> Result<()> {
    verify_root_unchanged(root)?;
    let path = root.join(STATE_FILE);
    check_state_file_safe(&path)?;
    check_state_file_safe(&path.with_extension("next"))?;
    let bytes = serde_json::to_vec(state)?;
    crate::home::replace(&path, &bytes)
}

fn scan_folder_blocking(
    root: &Path,
    cache: &HashMap<String, (DiskStamp, String)>,
) -> Result<ScanResult> {
    verify_root_unchanged(root)?;
    let mut out = ScanResult::default();
    let now_s = now_secs();

    fn walk(
        dir: &Path,
        prefix: &str,
        depth: usize,
        now_s: u64,
        cache: &HashMap<String, (DiskStamp, String)>,
        out: &mut ScanResult,
    ) {
        let entries_iter = match fs::read_dir(dir) {
            Ok(iter) => iter,
            Err(_) => {
                out.had_dir_error = true;
                return;
            }
        };
        let mut entries = Vec::new();
        for item in entries_iter {
            match item {
                Ok(entry) => entries.push(entry),
                Err(_) => out.had_dir_error = true,
            }
        }
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => {
                    out.had_dir_error = true;
                    continue;
                }
            };
            let raw_name = entry.file_name();
            let Some(seg) = raw_name.to_str() else {
                continue;
            };
            let rel_path = if prefix.is_empty() {
                seg.to_owned()
            } else {
                format!("{prefix}/{seg}")
            };

            if ft.is_symlink() {
                if validate_rel_path(&rel_path).is_some() {
                    out.skipped_paths.insert(rel_path.clone());
                    out.warnings.push(format!(
                        "Skipping symlink {} inside synced folder.",
                        sanitize_label(&rel_path)
                    ));
                }
                continue;
            }

            if file_name(seg).is_none() {
                // Hidden files (including .leynet-sync.json, temp files, .DS_Store, .git)
                // and unsafe names are intentionally ignored.
                continue;
            }

            if ft.is_dir() {
                if depth >= MAX_DEPTH {
                    out.skipped_paths.insert(rel_path.clone());
                    out.warnings.push(format!(
                        "Skipping folder {} (exceeds max depth {MAX_DEPTH}).",
                        sanitize_label(&rel_path)
                    ));
                    continue;
                }
                if rel_path.len() <= 240 {
                    walk(&entry.path(), &rel_path, depth + 1, now_s, cache, out);
                } else {
                    out.skipped_paths.insert(rel_path);
                }
                continue;
            }

            if !ft.is_file() {
                out.skipped_paths.insert(rel_path);
                continue;
            }

            if validate_rel_path(&rel_path).is_none() {
                continue;
            }

            if out.files.len() >= MAX_FILES {
                out.hit_file_limit = true;
                out.warnings.push(format!(
                    "Synced folder reached the {MAX_FILES}-file limit; additional files are skipped."
                ));
                return;
            }

            let path = entry.path();
            let meta = match path.symlink_metadata() {
                Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
                _ => {
                    out.skipped_paths.insert(rel_path);
                    continue;
                }
            };
            if meta.len() > MAX_FILE_SIZE {
                out.skipped_paths.insert(rel_path.clone());
                out.warnings.push(format!(
                    "Skipping {} (larger than {} MiB sync limit).",
                    sanitize_label(&rel_path),
                    MAX_FILE_SIZE >> 20
                ));
                continue;
            }

            let (stamp, mtime_ms) = disk_stamp(&meta);
            let can_use_cache = now_s.saturating_sub(stamp.mtime_secs) > RACY_CLEAN_SECS;
            if can_use_cache
                && let Some((cached_stamp, cached_hash)) = cache.get(&rel_path)
                && cached_stamp == &stamp
            {
                out.files.insert(
                    rel_path,
                    ScannedFile {
                        sha256: cached_hash.clone(),
                        disk: stamp,
                        mtime_ms,
                    },
                );
                continue;
            }

            let mut file = match open_nofollow_read(&path) {
                Ok(f) => f,
                Err(_) => {
                    out.skipped_paths.insert(rel_path);
                    continue;
                }
            };
            let Ok(open_meta) = file.metadata() else {
                out.skipped_paths.insert(rel_path);
                continue;
            };
            if !open_meta.is_file() || open_meta.len() > MAX_FILE_SIZE {
                out.skipped_paths.insert(rel_path);
                continue;
            }
            let Ok((sha256, bytes_read)) = hash_file_bounded(&mut file) else {
                out.skipped_paths.insert(rel_path);
                continue;
            };
            let Ok(after_meta) = file.metadata() else {
                out.skipped_paths.insert(rel_path);
                continue;
            };
            let (after_stamp, after_ms) = disk_stamp(&after_meta);
            if bytes_read != after_meta.len() || after_stamp != stamp {
                // File changed while reading; pick it up cleanly on the next scan.
                out.skipped_paths.insert(rel_path);
                continue;
            }
            out.files.insert(
                rel_path,
                ScannedFile {
                    sha256,
                    disk: after_stamp,
                    mtime_ms: after_ms,
                },
            );
        }
    }

    walk(root, "", 0, now_s, cache, &mut out);
    Ok(out)
}

// ---------------------------------------------------------------------------
// FolderSync runtime methods
// ---------------------------------------------------------------------------

impl FolderSync {
    fn open(spec: &SyncSpec, own_id: String) -> Result<Self> {
        let root = init_sync_root(spec.dir())?;
        cleanup_stale_temps(&root);
        let state = load_state(&root)?;
        Ok(Self {
            name: spec.name().to_owned(),
            root,
            own_id,
            state: tokio::sync::Mutex::new(state),
            scan_gate: tokio::sync::Mutex::new(None),
            warned: std::sync::Mutex::new(BTreeSet::new()),
        })
    }

    fn warn_once(&self, message: String) {
        if let Ok(mut seen) = self.warned.lock() {
            if seen.len() > 256 {
                seen.clear();
            }
            if seen.insert(message.clone()) {
                eprintln!("Sync {}: {message}", self.name);
            }
        }
    }

    async fn refresh_local(self: &Arc<Self>, force: bool) -> Result<()> {
        let mut gate = self.scan_gate.lock().await;
        if !force
            && let Some(last) = *gate
            && last.elapsed() < SCAN_COALESCE
        {
            return Ok(());
        }

        let before = self.state.lock().await.entries.clone();
        let cache: HashMap<String, (DiskStamp, String)> = before
            .iter()
            .filter(|(_, rec)| !rec.entry.deleted)
            .filter_map(|(k, rec)| {
                let disk = rec.disk.clone()?;
                Some((k.clone(), (disk, rec.entry.sha256.clone())))
            })
            .collect();

        let root = self.root.clone();
        let known = !before.is_empty();
        let mut scan = tokio::task::spawn_blocking(move || {
            let scan = scan_folder_blocking(&root, &cache)?;
            // An unmounted drive leaves an empty folder behind. Its files are
            // not deleted, and no other device may delete them.
            if known && !root.join(STATE_FILE).is_file() {
                return Err(Failure::Message(format!(
                    "{STATE_FILE} is gone. Reconnect the drive, or restart leynet up if you removed it."
                )));
            }
            Ok(scan)
        })
        .await
        .map_err(|_| Error::State)??;

        for warning in &scan.warnings {
            self.warn_once(warning.clone());
        }

        let mut state = self.state.lock().await;
        // Files kept arriving during the scan, which may have missed them.
        let paths = before.keys().chain(state.entries.keys());
        scan.raced = paths
            .filter(|path| before.get(*path) != state.entries.get(*path))
            .cloned()
            .collect();
        if apply_local_scan(&mut state, &self.own_id, scan, now_ms()) {
            let snapshot = state.clone();
            let root = self.root.clone();
            tokio::task::spawn_blocking(move || save_state(&root, &snapshot))
                .await
                .map_err(|_| Error::State)??;
        }
        *gate = Some(Instant::now());
        Ok(())
    }

    async fn manifest(&self) -> ManifestResponse {
        let state = self.state.lock().await;
        let entries = state
            .entries
            .iter()
            .map(|(k, rec)| (k.clone(), rec.entry.clone()))
            .collect();
        ManifestResponse {
            version: PROTOCOL_VERSION,
            device_id: self.own_id.clone(),
            entries,
        }
    }

    async fn lookup_entry(&self, rel_path: &str) -> Option<SyncEntry> {
        let state = self.state.lock().await;
        state.entries.get(rel_path).map(|rec| rec.entry.clone())
    }

    async fn reconcile_with_peer(
        self: &Arc<Self>,
        client: &ServiceClient,
        peer_id: &str,
        peer_name: &str,
    ) -> Result<Duration> {
        self.refresh_local(false).await?;
        let (manifest, size) = fetch_manifest(client, peer_id).await?;
        let actions = {
            let state = self.state.lock().await;
            plan_reconcile(&state.entries, &manifest.entries)
        };
        if actions.is_empty() {
            // Asking for a long list all the time would use up the connection.
            let pause = Duration::from_millis(size as u64 * 1000 / POLL_RATE);
            return Ok(pause.max(SYNC_INTERVAL));
        }
        let display_peer = sanitize_label(peer_name);
        for action in actions {
            if let Err(err) = self.execute_action(client, &display_peer, action).await {
                // Keep transport/protocol errors fatal so the peer loop reconnects,
                // while isolating per-path local filesystem blockers (such as a user
                // symlink, file-vs-directory collision, or case-colliding directory)
                // so one blocked path never starves all other files in the folder.
                match &err {
                    Failure::Network(_) => return Err(err),
                    Failure::Message(_) | Failure::Io(_) => {
                        self.warn_once(format!("Skipped path during sync: {err}"));
                    }
                }
            }
        }
        Ok(SYNC_INTERVAL)
    }

    async fn execute_action(
        self: &Arc<Self>,
        client: &ServiceClient,
        peer_name: &str,
        action: ReconcileAction,
    ) -> Result<()> {
        match action {
            ReconcileAction::AdoptMetadata { rel_path, entry } => {
                let mut state = self.state.lock().await;
                if let Some(rec) = state.entries.get_mut(&rel_path)
                    && rec.entry.deleted == entry.deleted
                    && (entry.deleted || rec.entry.sha256 == entry.sha256)
                {
                    rec.entry = entry;
                    prune_tombstones(&mut state.entries);
                    let snapshot = state.clone();
                    let root = self.root.clone();
                    tokio::task::spawn_blocking(move || save_state(&root, &snapshot))
                        .await
                        .map_err(|_| Error::State)??;
                }
            }
            ReconcileAction::PullFile {
                rel_path,
                entry,
                expected_local_sha256,
            } => {
                let FetchOutcome::Fetched(temp) =
                    fetch_file_to_temp(client, &self.root, &rel_path, &entry.sha256, entry.size)
                        .await?
                else {
                    return Ok(());
                };
                let mut state = self.state.lock().await;
                let unchanged = match (&expected_local_sha256, state.entries.get(&rel_path)) {
                    (Some(exp), Some(rec)) => !rec.entry.deleted && rec.entry.sha256 == *exp,
                    (None, None) => true,
                    (None, Some(rec)) => rec.entry.deleted,
                    _ => false,
                };
                if !unchanged {
                    return Ok(());
                }
                let cached_stamp = state.entries.get(&rel_path).and_then(|r| r.disk.clone());
                let fallback_conflict_rel = conflict_rel_path(&rel_path, &entry, &state.entries);
                let root = self.root.clone();
                let rel_clone = rel_path.clone();
                let exp_clone = expected_local_sha256.clone();
                let committed = tokio::task::spawn_blocking(
                    move || -> Result<Option<(String, DiskStamp, bool)>> {
                        let safe = match &exp_clone {
                            Some(exp) => disk_matches_expected(
                                &root,
                                &rel_clone,
                                exp,
                                cached_stamp.as_ref(),
                                false,
                            )?,
                            None => disk_is_absent(&root, &rel_clone)?,
                        };
                        if !safe {
                            return Ok(None);
                        }
                        let (parent, name) = safe_ensure_parent_dir(&root, &rel_clone)?;
                        let dest = parent.join(&name);
                        // On case-insensitive filesystems (macOS APFS / Windows NTFS),
                        // a differently-cased live file may already occupy `dest` even
                        // though exact-case `name` is absent. Preserve the incoming file
                        // as a conflict copy instead of silently clobbering the sibling.
                        let case_collides = exp_clone.is_none()
                            && dest.symlink_metadata().is_ok()
                            && !dir_has_exact_entry(&parent, &name)?;
                        if case_collides {
                            let Some(conflict_rel) = fallback_conflict_rel else {
                                return Ok(None);
                            };
                            if !disk_is_absent(&root, &conflict_rel)? {
                                return Ok(None);
                            }
                            let (c_parent, c_name) = safe_ensure_parent_dir(&root, &conflict_rel)?;
                            let c_dest = c_parent.join(&c_name);
                            ensure_dest_not_symlink_or_dir(&c_dest)?;
                            temp.persist(&c_dest)?;
                            let meta = c_dest.symlink_metadata()?;
                            let (stamp, _) = disk_stamp(&meta);
                            return Ok(Some((conflict_rel, stamp, true)));
                        }
                        ensure_dest_not_symlink_or_dir(&dest)?;
                        temp.persist(&dest)?;
                        let meta = dest.symlink_metadata()?;
                        let (stamp, _) = disk_stamp(&meta);
                        Ok(Some((rel_clone, stamp, false)))
                    },
                )
                .await
                .map_err(|_| Error::State)??;

                if let Some((saved_rel, stamp, was_case_collision)) = committed {
                    let stored_entry = if was_case_collision {
                        make_conflict_entry(&entry)
                    } else {
                        entry
                    };
                    state.entries.insert(
                        saved_rel.clone(),
                        LocalRecord {
                            entry: stored_entry,
                            disk: Some(stamp),
                        },
                    );
                    prune_tombstones(&mut state.entries);
                    let snapshot = state.clone();
                    let root = self.root.clone();
                    tokio::task::spawn_blocking(move || save_state(&root, &snapshot))
                        .await
                        .map_err(|_| Error::State)??;
                    if was_case_collision {
                        eprintln!(
                            "Case collision in {}/{}: preserved as {}/{}.",
                            self.name,
                            sanitize_label(&rel_path),
                            self.name,
                            sanitize_label(&saved_rel)
                        );
                    } else {
                        eprintln!(
                            "Synced {}/{} from {peer_name}.",
                            self.name,
                            sanitize_label(&saved_rel)
                        );
                    }
                }
            }
            ReconcileAction::ApplyDelete {
                rel_path,
                entry,
                expected_local_sha256,
            } => {
                let mut state = self.state.lock().await;
                let unchanged = match (&expected_local_sha256, state.entries.get(&rel_path)) {
                    (Some(exp), Some(rec)) => !rec.entry.deleted && rec.entry.sha256 == *exp,
                    (None, None) => true,
                    (None, Some(rec)) => rec.entry.deleted,
                    _ => false,
                };
                if !unchanged {
                    return Ok(());
                }
                let root = self.root.clone();
                let rel_clone = rel_path.clone();
                let exp_clone = expected_local_sha256.clone();
                let removed = tokio::task::spawn_blocking(move || -> Result<Option<bool>> {
                    match &exp_clone {
                        Some(exp) => {
                            // Always verify exact SHA-256 right before deleting a live file.
                            if !disk_matches_expected(&root, &rel_clone, exp, None, true)? {
                                return Ok(None);
                            }
                            let Some((canon, _, _)) =
                                safe_resolve_existing_file(&root, &rel_clone)?
                            else {
                                return Ok(Some(false));
                            };
                            fs::remove_file(&canon)?;
                            prune_empty_parents(&root, &canon);
                            Ok(Some(true))
                        }
                        None => {
                            if !disk_is_absent(&root, &rel_clone)? {
                                return Ok(None);
                            }
                            Ok(Some(false))
                        }
                    }
                })
                .await
                .map_err(|_| Error::State)??;

                if let Some(deleted_from_disk) = removed {
                    state
                        .entries
                        .insert(rel_path.clone(), LocalRecord { entry, disk: None });
                    prune_tombstones(&mut state.entries);
                    let snapshot = state.clone();
                    let root = self.root.clone();
                    tokio::task::spawn_blocking(move || save_state(&root, &snapshot))
                        .await
                        .map_err(|_| Error::State)??;
                    if deleted_from_disk {
                        eprintln!(
                            "Removed {}/{} (deleted on {peer_name}).",
                            self.name,
                            sanitize_label(&rel_path)
                        );
                    }
                }
            }
            ReconcileAction::ConflictLocalLoses {
                rel_path,
                winner,
                loser,
                conflict_rel,
                conflict_entry,
            } => {
                let FetchOutcome::Fetched(winner_temp) =
                    fetch_file_to_temp(client, &self.root, &rel_path, &winner.sha256, winner.size)
                        .await?
                else {
                    return Ok(());
                };
                let mut state = self.state.lock().await;
                let still_matching = state
                    .entries
                    .get(&rel_path)
                    .is_some_and(|rec| !rec.entry.deleted && rec.entry.sha256 == loser.sha256);
                if !still_matching {
                    return Ok(());
                }
                let root = self.root.clone();
                let rel_clone = rel_path.clone();
                let conflict_clone = conflict_rel.clone();
                let loser_sha = loser.sha256.clone();
                let committed = tokio::task::spawn_blocking(
                    move || -> Result<Option<(DiskStamp, DiskStamp)>> {
                        let Some((_, mut local_file, _)) =
                            safe_resolve_existing_file(&root, &rel_clone)?
                        else {
                            return Ok(None);
                        };
                        let (parent, base_name) = safe_ensure_parent_dir(&root, &rel_clone)?;
                        let (conflict_parent, conflict_name) =
                            safe_ensure_parent_dir(&root, &conflict_clone)?;
                        let conflict_dest = conflict_parent.join(conflict_name);
                        ensure_dest_not_symlink_or_dir(&conflict_dest)?;

                        let conflict_stamp = if disk_matches_expected(
                            &root,
                            &conflict_clone,
                            &loser_sha,
                            None,
                            true,
                        )? {
                            let meta = conflict_dest.symlink_metadata()?;
                            disk_stamp(&meta).0
                        } else {
                            if !disk_is_absent(&root, &conflict_clone)? {
                                return Ok(None);
                            }
                            let Some(copy_temp) = copy_file_to_temp_verifying(
                                &mut local_file,
                                &conflict_parent,
                                &loser_sha,
                            )?
                            else {
                                return Ok(None);
                            };
                            copy_temp.persist(&conflict_dest)?;
                            let meta = conflict_dest.symlink_metadata()?;
                            disk_stamp(&meta).0
                        };
                        drop(local_file);

                        let dest = parent.join(base_name);
                        ensure_dest_not_symlink_or_dir(&dest)?;
                        winner_temp.persist(&dest)?;
                        let winner_meta = dest.symlink_metadata()?;
                        let (winner_stamp, _) = disk_stamp(&winner_meta);
                        Ok(Some((winner_stamp, conflict_stamp)))
                    },
                )
                .await
                .map_err(|_| Error::State)??;

                if let Some((winner_stamp, conflict_stamp)) = committed {
                    state.entries.insert(
                        conflict_rel.clone(),
                        LocalRecord {
                            entry: conflict_entry,
                            disk: Some(conflict_stamp),
                        },
                    );
                    state.entries.insert(
                        rel_path.clone(),
                        LocalRecord {
                            entry: winner,
                            disk: Some(winner_stamp),
                        },
                    );
                    prune_tombstones(&mut state.entries);
                    let snapshot = state.clone();
                    let root = self.root.clone();
                    tokio::task::spawn_blocking(move || save_state(&root, &snapshot))
                        .await
                        .map_err(|_| Error::State)??;
                    eprintln!(
                        "Conflict in {}/{}: saved {}/{}.",
                        self.name,
                        sanitize_label(&rel_path),
                        self.name,
                        sanitize_label(&conflict_rel)
                    );
                }
            }
            ReconcileAction::ConflictLocalWins {
                rel_path,
                winner,
                loser,
                conflict_rel,
                conflict_entry,
            } => {
                let FetchOutcome::Fetched(loser_temp) =
                    fetch_file_to_temp(client, &self.root, &rel_path, &loser.sha256, loser.size)
                        .await?
                else {
                    return Ok(());
                };
                let mut state = self.state.lock().await;
                let still_matching = state
                    .entries
                    .get(&rel_path)
                    .is_some_and(|rec| !rec.entry.deleted && rec.entry.sha256 == winner.sha256);
                if !still_matching {
                    return Ok(());
                }
                let cached_stamp = state.entries.get(&rel_path).and_then(|r| r.disk.clone());
                let root = self.root.clone();
                let rel_clone = rel_path.clone();
                let conflict_clone = conflict_rel.clone();
                let winner_sha = winner.sha256.clone();
                let loser_sha = loser.sha256.clone();
                let committed =
                    tokio::task::spawn_blocking(move || -> Result<Option<DiskStamp>> {
                        if !disk_matches_expected(
                            &root,
                            &rel_clone,
                            &winner_sha,
                            cached_stamp.as_ref(),
                            false,
                        )? {
                            return Ok(None);
                        }
                        let (conflict_parent, conflict_name) =
                            safe_ensure_parent_dir(&root, &conflict_clone)?;
                        let conflict_dest = conflict_parent.join(conflict_name);
                        ensure_dest_not_symlink_or_dir(&conflict_dest)?;
                        if disk_matches_expected(&root, &conflict_clone, &loser_sha, None, true)? {
                            let meta = conflict_dest.symlink_metadata()?;
                            return Ok(Some(disk_stamp(&meta).0));
                        }
                        if !disk_is_absent(&root, &conflict_clone)? {
                            return Ok(None);
                        }
                        loser_temp.persist(&conflict_dest)?;
                        let meta = conflict_dest.symlink_metadata()?;
                        Ok(Some(disk_stamp(&meta).0))
                    })
                    .await
                    .map_err(|_| Error::State)??;

                if let Some(conflict_stamp) = committed {
                    state.entries.insert(
                        conflict_rel.clone(),
                        LocalRecord {
                            entry: conflict_entry,
                            disk: Some(conflict_stamp),
                        },
                    );
                    if let Some(rec) = state.entries.get_mut(&rel_path) {
                        rec.entry = winner;
                    }
                    prune_tombstones(&mut state.entries);
                    let snapshot = state.clone();
                    let root = self.root.clone();
                    tokio::task::spawn_blocking(move || save_state(&root, &snapshot))
                        .await
                        .map_err(|_| Error::State)??;
                    eprintln!(
                        "Conflict in {}/{}: saved {}/{}.",
                        self.name,
                        sanitize_label(&rel_path),
                        self.name,
                        sanitize_label(&conflict_rel)
                    );
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Wire protocol: RPC server and client helpers
// ---------------------------------------------------------------------------

async fn serve_folder(
    node: Arc<Node>,
    folder: Arc<FolderSync>,
    allowed: BTreeSet<Id>,
) -> Result<()> {
    let svc = service_name(&folder.own_id, &folder.name);
    let services = node.net.serve(&svc);
    let mut services = if allowed.is_empty() {
        services.allow_members()
    } else {
        services.allow(allowed.iter().copied())
    };
    let permits = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let request = match services.accept().await {
            Ok(request) => request,
            Err(_) => {
                node.net.snapshot()?;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let folder = folder.clone();
        let allowed = allowed.clone();
        let node = node.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let cap = format!("sync:{}", folder.name);
            if !node.grants.permits(request.peer().id(), &cap) {
                return;
            }
            handle_request(folder, allowed, request).await;
        });
    }
}

async fn respond_fetch_header(request: Request, header: FetchHeader) {
    if let Ok(bytes) = serde_json::to_vec(&header) {
        let _ = request.respond(bytes).await;
    }
}

async fn handle_request(folder: Arc<FolderSync>, allowed: BTreeSet<Id>, mut request: Request) {
    if !allowed.is_empty() && !allowed.contains(&request.peer().id()) {
        return;
    }
    if request.body.len() > MAX_REQUEST_BYTES {
        return;
    }
    let Ok(req) = serde_json::from_slice::<SyncRequest>(&request.body) else {
        return;
    };
    match req {
        SyncRequest::Manifest => {
            let _ = folder.refresh_local(false).await;
            let mut manifest = folder.manifest().await;
            let Ok(mut bytes) = serde_json::to_vec(&manifest) else {
                return;
            };
            if bytes.len() > MAX_MANIFEST_BYTES {
                // Shed oldest tombstones first so active files remain syncable under wire limits.
                let mut tombstones: Vec<(u64, String)> = manifest
                    .entries
                    .iter()
                    .filter(|(_, e)| e.deleted)
                    .map(|(p, e)| (e.mtime_ms, p.clone()))
                    .collect();
                tombstones.sort();
                let mut size = bytes.len();
                for (_, path) in tombstones {
                    if size <= MAX_MANIFEST_BYTES {
                        break;
                    }
                    if let Some(entry) = manifest.entries.remove(&path) {
                        size = size.saturating_sub(
                            path.len() + serde_json::to_vec(&entry).map_or(0, |e| e.len()) + 4,
                        );
                    }
                }
                let Ok(next) = serde_json::to_vec(&manifest) else {
                    return;
                };
                bytes = next;
            }
            if bytes.len() > MAX_MANIFEST_BYTES {
                folder.warn_once(
                    "The list of files is too long to share. Use shorter names or fewer files."
                        .into(),
                );
                return;
            }
            for slice in bytes.chunks(CHUNK_SIZE) {
                if request.chunk(slice).await.is_err() {
                    return;
                }
            }
            let _ = request.finish().await;
        }
        SyncRequest::Fetch {
            rel_path,
            expected_sha256,
        } => {
            if validate_rel_path(&rel_path).is_none() || !is_valid_sha256(&expected_sha256) {
                respond_fetch_header(
                    request,
                    FetchHeader::Refused {
                        reason: "invalid path or digest".into(),
                    },
                )
                .await;
                return;
            }
            let Some(entry) = folder.lookup_entry(&rel_path).await else {
                respond_fetch_header(request, FetchHeader::NotFound).await;
                return;
            };
            if entry.deleted {
                respond_fetch_header(request, FetchHeader::NotFound).await;
                return;
            }
            if entry.sha256 != expected_sha256 {
                respond_fetch_header(request, FetchHeader::Changed).await;
                return;
            }
            let root = folder.root.clone();
            let rel_clone = rel_path.clone();
            let opened =
                tokio::task::spawn_blocking(move || safe_resolve_existing_file(&root, &rel_clone))
                    .await;
            let (file, size) = match opened {
                Ok(Ok(Some((_, file, meta)))) => (file, meta.len()),
                Ok(Ok(None)) => {
                    respond_fetch_header(request, FetchHeader::NotFound).await;
                    return;
                }
                _ => {
                    respond_fetch_header(
                        request,
                        FetchHeader::Refused {
                            reason: "file unavailable".into(),
                        },
                    )
                    .await;
                    return;
                }
            };
            if size > MAX_FILE_SIZE || size != entry.size {
                respond_fetch_header(request, FetchHeader::Changed).await;
                return;
            }
            let header = FetchHeader::Ok {
                size,
                sha256: expected_sha256,
            };
            let Ok(header_bytes) = serde_json::to_vec(&header) else {
                return;
            };
            if request.chunk(header_bytes).await.is_err() {
                return;
            }
            let mut async_file = tokio::fs::File::from_std(file);
            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut sent = 0u64;
            loop {
                let n = match async_file.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => return,
                };
                sent = sent.saturating_add(n as u64);
                if sent > size {
                    return;
                }
                if request.chunk(&buf[..n]).await.is_err() {
                    return;
                }
            }
            if sent == size {
                let _ = request.finish().await;
            }
        }
    }
}

/// A deadline that a slow connection can still meet.
fn time_for(bytes: u64) -> Duration {
    Duration::from_secs(60 + bytes / SLOWEST)
}

/// The next part of an answer. Fails early when nothing arrives any more.
async fn part(responses: &mut Responses) -> Result<Option<Vec<u8>>> {
    let part = tokio::time::timeout(IDLE_TIMEOUT, responses.next()).await;
    Ok(part.map_err(|_| Error::Unavailable)??)
}

async fn fetch_manifest(
    client: &ServiceClient,
    expected_peer: &str,
) -> Result<(ManifestResponse, usize)> {
    let body = serde_json::to_vec(&SyncRequest::Manifest)?;
    let limit = time_for(MAX_MANIFEST_BYTES as u64);
    let mut responses = tokio::time::timeout(IDLE_TIMEOUT, client.call(body, limit))
        .await
        .map_err(|_| Error::Unavailable)??;
    let mut raw = Vec::new();
    while let Some(chunk) = part(&mut responses).await? {
        if raw.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
            return Err(Error::Packet.into());
        }
        raw.extend_from_slice(&chunk);
    }
    let manifest: ManifestResponse = serde_json::from_slice(&raw)?;
    if manifest.version != PROTOCOL_VERSION
        || manifest.device_id != expected_peer
        || manifest.entries.len() > MAX_MANIFEST_ENTRIES
    {
        return Err(Error::Packet.into());
    }
    if !manifest
        .entries
        .iter()
        .all(|(path, entry)| validate_entry(path, entry))
    {
        return Err(Error::Packet.into());
    }
    Ok((manifest, raw.len()))
}

async fn fetch_file_to_temp(
    client: &ServiceClient,
    root: &Path,
    rel_path: &str,
    expected_sha256: &str,
    expected_size: u64,
) -> Result<FetchOutcome> {
    if expected_size > MAX_FILE_SIZE
        || validate_rel_path(rel_path).is_none()
        || !is_valid_sha256(expected_sha256)
    {
        return Err(Error::Packet.into());
    }
    let req = SyncRequest::Fetch {
        rel_path: rel_path.to_owned(),
        expected_sha256: expected_sha256.to_owned(),
    };
    let body = serde_json::to_vec(&req)?;
    let mut responses =
        tokio::time::timeout(IDLE_TIMEOUT, client.call(body, time_for(expected_size)))
            .await
            .map_err(|_| Error::Unavailable)??;
    let Some(header_bytes) = part(&mut responses).await? else {
        return Ok(FetchOutcome::RetryLater);
    };
    if header_bytes.len() > MAX_REQUEST_BYTES {
        return Err(Error::Packet.into());
    }
    let header: FetchHeader = serde_json::from_slice(&header_bytes).map_err(|_| Error::Packet)?;
    match header {
        FetchHeader::NotFound | FetchHeader::Changed => {
            while responses.next().await?.is_some() {}
            return Ok(FetchOutcome::RetryLater);
        }
        FetchHeader::Refused { .. } => {
            while responses.next().await?.is_some() {}
            return Ok(FetchOutcome::RetryLater);
        }
        FetchHeader::Ok { size, sha256 } => {
            if size != expected_size || size > MAX_FILE_SIZE || sha256 != expected_sha256 {
                return Err(Error::Packet.into());
            }
        }
    }

    let root_owned = root.to_path_buf();
    let rel_owned = rel_path.to_owned();
    let (guard, std_file) =
        tokio::task::spawn_blocking(move || -> Result<(TempFileGuard, File)> {
            let (parent, _) = safe_ensure_parent_dir(&root_owned, &rel_owned)?;
            create_temp_in_dir(&parent)
        })
        .await
        .map_err(|_| Error::State)??;

    let mut async_file = tokio::fs::File::from_std(std_file);
    let mut hasher = Sha256::new();
    let mut received = 0u64;
    while let Some(chunk) = part(&mut responses).await? {
        received = received.saturating_add(chunk.len() as u64);
        if received > expected_size || received > MAX_FILE_SIZE {
            return Err(Error::Packet.into());
        }
        hasher.update(&chunk);
        async_file.write_all(&chunk).await?;
    }
    async_file.sync_all().await?;
    drop(async_file);

    if received != expected_size {
        return Ok(FetchOutcome::RetryLater);
    }
    let digest = hex::encode(hasher.finalize());
    if digest != expected_sha256 {
        return Ok(FetchOutcome::RetryLater);
    }
    Ok(FetchOutcome::Fetched(guard))
}

async fn peer_sync_loop(folder: Arc<FolderSync>, peer: Peer, peer_id: String, peer_name: String) {
    let svc = service_name(&peer_id, &folder.name);
    let mut client: Option<ServiceClient> = None;
    let mut backoff = PEER_BACKOFF_INITIAL;

    loop {
        if client.is_none() {
            match tokio::time::timeout(CONNECT_TIMEOUT, peer.service_client(&svc)).await {
                Ok(Ok(connected)) => {
                    client = Some(connected);
                }
                Ok(Err(_)) | Err(_) => {
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(PEER_BACKOFF_MAX);
                    continue;
                }
            }
        }

        let Some(active) = client.as_ref() else {
            continue;
        };
        match folder
            .reconcile_with_peer(active, &peer_id, &peer_name)
            .await
        {
            Ok(pause) => {
                backoff = PEER_BACKOFF_INITIAL;
                tokio::time::sleep(pause).await;
            }
            Err(_) => {
                client = None;
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(PEER_BACKOFF_MAX);
            }
        }
    }
}

async fn supervise_folder(
    node: Arc<Node>,
    folder: Arc<FolderSync>,
    allowed: BTreeSet<Id>,
) -> Result<()> {
    let mut workers: HashMap<Id, tokio::task::AbortHandle> = HashMap::new();
    let mut tick = tokio::time::interval(SUPERVISOR_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tick.tick().await;
        if let Err(e) = folder.refresh_local(false).await {
            folder.warn_once(format!("Local scan deferred: {e}"));
        }

        let devices = node.devices()?;
        let mut online_allowed: BTreeMap<Id, (String, String)> = BTreeMap::new();
        for device in devices {
            if !device.online {
                continue;
            }
            let Ok(id) = Id::parse(&device.id) else {
                continue;
            };
            if !allowed.is_empty() && !allowed.contains(&id) {
                continue;
            }
            online_allowed.insert(id, (device.id, device.name));
        }

        workers.retain(|id, handle| {
            let keep = online_allowed.contains_key(id) && !handle.is_finished();
            if !keep {
                handle.abort();
            }
            keep
        });

        for (id, (peer_id, peer_name)) in online_allowed {
            if workers.contains_key(&id) {
                continue;
            }
            let Ok(peer) = node.net.peer(id) else {
                continue;
            };
            let folder_clone = folder.clone();
            let handle =
                tokio::spawn(peer_sync_loop(folder_clone, peer, peer_id, peer_name)).abort_handle();
            workers.insert(id, handle);
        }
    }
}

fn check_no_overlapping_roots(roots: &[PathBuf]) -> Result<()> {
    for (i, a) in roots.iter().enumerate() {
        for b in roots.iter().skip(i + 1) {
            if a == b || a.starts_with(b) || b.starts_with(a) {
                return Err(
                    "Synced folders cannot be the same directory or nested inside each other."
                        .into(),
                );
            }
        }
    }
    Ok(())
}

/// Validate and create every configured sync directory up front so bad or
/// overlapping paths fail before `leynet up` binds sockets or announces readiness.
pub fn prepare(specs: &mut [SyncSpec]) -> Result<()> {
    let mut roots = Vec::with_capacity(specs.len());
    for spec in specs.iter_mut() {
        let root = init_sync_root(spec.dir())?;
        spec.dir = root.clone();
        roots.push(root);
    }
    check_no_overlapping_roots(&roots)?;
    Ok(())
}

pub async fn run(node: Arc<Node>, mut specs: Vec<SyncSpec>, allowed: BTreeSet<Id>) -> Result<()> {
    if specs.is_empty() {
        std::future::pending::<()>().await;
        return Ok(());
    }

    // Re-validate in case `run` is invoked without calling `prepare` first.
    prepare(&mut specs)?;

    // Wait until this device knows its own network ID (same as `serve::Server::attend`).
    let own_id = loop {
        let snapshot = node.snapshot()?;
        if snapshot.owner.is_some() {
            break snapshot.id;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };

    let mut folders = Vec::with_capacity(specs.len());
    for spec in &specs {
        let folder = Arc::new(FolderSync::open(spec, own_id.clone())?);
        folder.refresh_local(true).await?;
        eprintln!("Syncing {} ({}).", folder.name, folder.root.display());
        folders.push(folder);
    }

    let mut tasks = tokio::task::JoinSet::new();
    for folder in folders {
        tasks.spawn(serve_folder(node.clone(), folder.clone(), allowed.clone()));
        tasks.spawn(supervise_folder(node.clone(), folder, allowed.clone()));
    }

    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(Error::State.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER_A: &str = "0123456789abcdef";
    const PEER_B: &str = "fedcba9876543210";

    fn sha(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    fn clock(pairs: &[(&str, u64)]) -> VersionClock {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()
    }

    fn live_entry(data: &[u8], mtime_ms: u64, origin: &str, ver: &[(&str, u64)]) -> SyncEntry {
        SyncEntry {
            sha256: sha(data),
            size: data.len() as u64,
            mtime_ms,
            deleted: false,
            version: clock(ver),
            origin: origin.to_owned(),
        }
    }

    fn tombstone_entry(
        prev_data: &[u8],
        mtime_ms: u64,
        origin: &str,
        ver: &[(&str, u64)],
    ) -> SyncEntry {
        SyncEntry {
            sha256: sha(prev_data),
            size: 0,
            mtime_ms,
            deleted: true,
            version: clock(ver),
            origin: origin.to_owned(),
        }
    }

    fn rec(entry: SyncEntry) -> LocalRecord {
        LocalRecord { entry, disk: None }
    }

    #[test]
    fn sync_spec_parsing_and_validation() {
        let ok = SyncSpec::from_str("notes-1=/tmp/notes").expect("valid spec");
        assert_eq!(ok.name(), "notes-1");
        assert_eq!(ok.dir(), Path::new("/tmp/notes"));

        assert!(SyncSpec::from_str("no-equals").is_err());
        assert!(SyncSpec::from_str("=dir").is_err());
        assert!(SyncSpec::from_str("name=").is_err());
        assert!(SyncSpec::from_str("BadCase=/tmp/a").is_err());
        assert!(SyncSpec::from_str("has_under=/tmp/a").is_err());
        assert!(SyncSpec::from_str(&format!("{}=/tmp/a", "a".repeat(33))).is_err());
    }

    #[test]
    fn rel_path_rejects_traversal_hidden_and_reserved() {
        assert!(validate_rel_path("hello.txt").is_some());
        assert!(validate_rel_path("sub/deep/file.bin").is_some());

        for bad in [
            "",
            ".leynet-sync.json",
            ".hidden",
            "sub/.secret",
            "../escape.txt",
            "sub/../escape.txt",
            "/etc/passwd",
            "sub/trailing/",
            "sub\\win.txt",
            "CON.txt",
            "sub/nul",
            "COM1.log",
            "bad\x00name.txt",
            "bidi\u{202e}txt",
            "a/b/c/d/e/f/g/h/i/too-deep.txt",
        ] {
            assert!(validate_rel_path(bad).is_none(), "expected reject: {bad:?}");
        }
    }

    #[test]
    fn conflict_filename_format_and_bounds() {
        let existing = BTreeMap::new();
        let loser = live_entry(b"other", 1_735_000_000_123, PEER_A, &[(PEER_A, 1)]);
        let path = conflict_rel_path("notes/readme.md", &loser, &existing).expect("conflict path");
        assert_eq!(path, "notes/readme.conflict-01234567-1735000000.md");

        let no_ext = conflict_rel_path("Makefile", &loser, &existing).expect("no ext");
        assert_eq!(no_ext, "Makefile.conflict-01234567-1735000000");

        // Long filename stays within 200-byte file_name limit and valid UTF-8.
        let long_name = format!("{}.txt", "é".repeat(95));
        let long_path = conflict_rel_path(&long_name, &loser, &existing).expect("long conflict");
        assert!(validate_rel_path(&long_path).is_some());
        assert!(long_path.len() <= 200);
        assert!(long_path.ends_with(".txt"));

        // Existing different hash at the primary conflict path disambiguates with short hash.
        let mut with_collision = BTreeMap::new();
        let other = live_entry(b"different", 1_735_000_000_000, PEER_A, &[(PEER_A, 1)]);
        with_collision.insert(path.clone(), rec(other));
        let disambiguated =
            conflict_rel_path("notes/readme.md", &loser, &with_collision).expect("disambiguated");
        assert!(disambiguated.starts_with("notes/readme.conflict-01234567-1735000000-"));
        assert!(disambiguated.ends_with(".md"));
        assert_ne!(disambiguated, path);
    }

    #[test]
    fn reconcile_create_update_delete_and_conflict() {
        // 1. Remote creates a file we don't have -> PullFile.
        let local = BTreeMap::new();
        let mut remote = BTreeMap::new();
        let v1 = live_entry(b"v1", 1000, PEER_A, &[(PEER_A, 1)]);
        remote.insert("a.txt".into(), v1.clone());
        let actions = plan_reconcile(&local, &remote);
        assert_eq!(
            actions,
            vec![ReconcileAction::PullFile {
                rel_path: "a.txt".into(),
                entry: v1.clone(),
                expected_local_sha256: None,
            }]
        );

        // 2. Remote updates twice while we were offline -> clean PullFile (no false conflict).
        let mut local = BTreeMap::new();
        local.insert("a.txt".into(), rec(v1.clone()));
        let v3 = live_entry(b"v3", 3000, PEER_A, &[(PEER_A, 3)]);
        remote.insert("a.txt".into(), v3.clone());
        let actions = plan_reconcile(&local, &remote);
        assert_eq!(
            actions,
            vec![ReconcileAction::PullFile {
                rel_path: "a.txt".into(),
                entry: v3.clone(),
                expected_local_sha256: Some(v1.sha256.clone()),
            }]
        );

        // 3. Remote deletes a synced file -> ApplyDelete referencing local sha256.
        local.insert("a.txt".into(), rec(v3.clone()));
        let del = tombstone_entry(b"v3", 4000, PEER_B, &[(PEER_A, 3), (PEER_B, 1)]);
        remote.insert("a.txt".into(), del.clone());
        let actions = plan_reconcile(&local, &remote);
        assert_eq!(
            actions,
            vec![ReconcileAction::ApplyDelete {
                rel_path: "a.txt".into(),
                entry: del.clone(),
                expected_local_sha256: Some(v3.sha256.clone()),
            }]
        );

        // 4. Concurrent edit vs delete -> live edit ALWAYS wins (zero data loss).
        let local_edit = live_entry(b"local-keep", 3500, PEER_A, &[(PEER_A, 4)]);
        local.insert("a.txt".into(), rec(local_edit.clone()));
        let actions = plan_reconcile(&local, &remote);
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            ReconcileAction::AdoptMetadata { rel_path, entry } => {
                assert_eq!(rel_path, "a.txt");
                assert!(!entry.deleted);
                assert_eq!(entry.sha256, local_edit.sha256);
                assert_eq!(entry.version, clock(&[(PEER_A, 4), (PEER_B, 1)]));
            }
            other => panic!("expected AdoptMetadata preserving live edit, got {other:?}"),
        }

        // 5. Concurrent divergent live edits -> symmetric deterministic winner & conflict copy.
        let edit_a = live_entry(b"from-a", 5000, PEER_A, &[(PEER_A, 2)]);
        let edit_b = live_entry(b"from-b", 6000, PEER_B, &[(PEER_A, 1), (PEER_B, 1)]);

        let mut local_a = BTreeMap::new();
        local_a.insert("doc.md".into(), rec(edit_a.clone()));
        let mut remote_b = BTreeMap::new();
        remote_b.insert("doc.md".into(), edit_b.clone());
        let actions_on_a = plan_reconcile(&local_a, &remote_b);
        assert_eq!(actions_on_a.len(), 1);
        let (conflict_from_a, merged_a) = match &actions_on_a[0] {
            ReconcileAction::ConflictLocalLoses {
                winner,
                loser,
                conflict_rel,
                ..
            } => {
                assert_eq!(winner.sha256, edit_b.sha256);
                assert_eq!(loser.sha256, edit_a.sha256);
                (conflict_rel.clone(), winner.version.clone())
            }
            other => panic!("expected ConflictLocalLoses on A, got {other:?}"),
        };

        let mut local_b = BTreeMap::new();
        local_b.insert("doc.md".into(), rec(edit_b.clone()));
        let mut remote_a = BTreeMap::new();
        remote_a.insert("doc.md".into(), edit_a.clone());
        let actions_on_b = plan_reconcile(&local_b, &remote_a);
        assert_eq!(actions_on_b.len(), 1);
        let (conflict_from_b, merged_b) = match &actions_on_b[0] {
            ReconcileAction::ConflictLocalWins {
                winner,
                loser,
                conflict_rel,
                ..
            } => {
                assert_eq!(winner.sha256, edit_b.sha256);
                assert_eq!(loser.sha256, edit_a.sha256);
                (conflict_rel.clone(), winner.version.clone())
            }
            other => panic!("expected ConflictLocalWins on B, got {other:?}"),
        };

        assert_eq!(conflict_from_a, conflict_from_b);
        assert_eq!(merged_a, merged_b);
        assert_eq!(merged_a, clock(&[(PEER_A, 2), (PEER_B, 1)]));
    }

    #[test]
    fn local_scan_persistence_and_symlink_rejection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        fs::create_dir_all(root.join("sub"))?;
        fs::write(root.join("hello.txt"), b"hello world")?;
        fs::write(root.join("sub/nested.bin"), b"0123456789")?;
        fs::write(root.join(".ignored"), b"secret")?;

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir()?;
            let secret = outside.path().join("outside.txt");
            fs::write(&secret, b"do not leak")?;
            std::os::unix::fs::symlink(&secret, root.join("escape.txt"))?;
        }

        let mut state = load_state(&root)?;
        let scan = scan_folder_blocking(&root, &HashMap::new())?;
        assert!(scan.files.contains_key("hello.txt"));
        assert!(scan.files.contains_key("sub/nested.bin"));
        assert!(!scan.files.contains_key(".ignored"));
        assert!(!scan.files.contains_key("escape.txt"));

        #[cfg(unix)]
        {
            assert!(scan.skipped_paths.contains("escape.txt"));
            assert!(safe_resolve_existing_file(&root, "escape.txt").is_err());
        }

        assert!(apply_local_scan(&mut state, PEER_A, scan, 10_000));
        save_state(&root, &state)?;

        // Reload after restart: state survives cleanly and distinguishes local deletion.
        let mut reloaded = load_state(&root)?;
        assert_eq!(reloaded.entries.len(), 2);
        assert_eq!(
            reloaded.entries["hello.txt"].entry.sha256,
            sha(b"hello world")
        );

        fs::remove_file(root.join("hello.txt"))?;
        let scan2 = scan_folder_blocking(&root, &HashMap::new())?;
        assert!(apply_local_scan(&mut reloaded, PEER_A, scan2, 20_000));
        assert!(reloaded.entries["hello.txt"].entry.deleted);
        assert_eq!(
            reloaded.entries["hello.txt"].entry.version,
            clock(&[(PEER_A, 2)])
        );

        // Overlapping sync roots are rejected.
        assert!(check_no_overlapping_roots(&[root.clone(), root.join("sub")]).is_err());
        assert!(check_no_overlapping_roots(&[root.clone(), root]).is_err());
        Ok(())
    }

    #[test]
    fn validate_entry_and_skipped_subtree_safety() {
        let valid = live_entry(b"ok", 1000, PEER_A, &[(PEER_A, 1)]);
        assert!(validate_entry("ok.txt", &valid));

        // Oversized file size fails closed.
        let mut oversized = valid.clone();
        oversized.size = MAX_FILE_SIZE + 1;
        assert!(!validate_entry("ok.txt", &oversized));

        // Tombstone with non-zero size fails closed.
        let mut bad_del = tombstone_entry(b"ok", 1000, PEER_A, &[(PEER_A, 1)]);
        bad_del.size = 1;
        assert!(!validate_entry("ok.txt", &bad_del));

        // Invalid sha256 or uppercase hex fails closed.
        let mut bad_sha = valid.clone();
        bad_sha.sha256 = "A".repeat(64);
        assert!(!validate_entry("ok.txt", &bad_sha));

        // Empty version clock or > MAX_VCLOCK_PEERS fails closed.
        let mut empty_clock = valid.clone();
        empty_clock.version.clear();
        assert!(!validate_entry("ok.txt", &empty_clock));

        let mut huge_clock = valid.clone();
        for i in 0..=MAX_VCLOCK_PEERS {
            huge_clock.version.insert(format!("{i:016x}"), 1);
        }
        assert!(!validate_entry("ok.txt", &huge_clock));

        // Skipped parent directory protects descendant entries from false tombstones.
        let mut state = PersistedState::new();
        state.entries.insert(
            "sub/keep.txt".into(),
            rec(live_entry(b"keep", 1000, PEER_A, &[(PEER_A, 1)])),
        );
        let mut scan = ScanResult::default();
        scan.skipped_paths.insert("sub".into());
        assert!(!apply_local_scan(&mut state, PEER_A, scan, 5000));
        assert!(!state.entries["sub/keep.txt"].entry.deleted);
    }

    #[test]
    fn tombstone_pruning_caps_state_size() {
        let mut entries = BTreeMap::new();
        for i in 0..(MAX_TOMBSTONES + 25) {
            let name = format!("f{i}.txt");
            let entry = tombstone_entry(name.as_bytes(), i as u64 + 1, PEER_A, &[(PEER_A, 2)]);
            entries.insert(name, rec(entry));
        }
        prune_tombstones(&mut entries);
        assert_eq!(entries.len(), MAX_TOMBSTONES);
        // Oldest tombstones (f0..f24) were pruned, newest remain.
        assert!(!entries.contains_key("f0.txt"));
        assert!(entries.contains_key(&format!("f{}.txt", MAX_TOMBSTONES + 24)));
    }

    fn folder(root: &Path) -> Result<Arc<FolderSync>> {
        let spec = SyncSpec {
            name: "notes".into(),
            dir: root.to_owned(),
        };
        Ok(Arc::new(FolderSync::open(&spec, PEER_A.into())?))
    }

    #[tokio::test]
    async fn a_file_that_arrives_during_a_scan_is_not_taken_for_deleted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("old.txt"), b"old")?;
        folder.refresh_local(true).await?;

        let mut scan = Box::pin(folder.refresh_local(true));
        let started =
            std::future::poll_fn(|cx| std::task::Poll::Ready(scan.as_mut().poll(cx).is_pending()));
        assert!(started.await);
        // The scan has read the folder, and its result waits.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let arrived = live_entry(b"new", 1000, PEER_B, &[(PEER_B, 1)]);
        fs::write(folder.root.join("new.txt"), b"new")?;
        fs::write(folder.root.join("old.txt"), b"newer")?;
        let update = live_entry(b"newer", 2000, PEER_B, &[(PEER_A, 1), (PEER_B, 1)]);
        {
            let mut state = folder.state.lock().await;
            state.entries.insert("new.txt".into(), rec(arrived.clone()));
            state.entries.insert("old.txt".into(), rec(update.clone()));
        }
        scan.await?;
        for _ in 0..2 {
            assert_eq!(folder.lookup_entry("new.txt").await, Some(arrived.clone()));
            assert_eq!(folder.lookup_entry("old.txt").await, Some(update.clone()));
            folder.refresh_local(true).await?;
        }
        Ok(())
    }

    #[test]
    fn a_large_file_may_take_longer_on_a_slow_connection() {
        let minutes = |bytes| time_for(bytes).as_secs() / 60;
        assert_eq!(minutes(0), 1);
        // 64 MiB at 1 Mbit/s takes nine minutes.
        assert!(minutes(MAX_FILE_SIZE) > 60);
    }

    #[tokio::test]
    async fn an_unmounted_folder_deletes_nothing_elsewhere() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("keep.txt"), b"keep")?;
        folder.refresh_local(true).await?;
        // An unmounted drive leaves its empty mount point behind.
        fs::remove_file(folder.root.join("keep.txt"))?;
        fs::remove_file(folder.root.join(STATE_FILE))?;
        assert!(folder.refresh_local(true).await.is_err());
        let entry = folder.lookup_entry("keep.txt").await;
        assert!(entry.is_some_and(|e| !e.deleted));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_private_file_stays_private_when_it_is_replaced() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("diary.txt");
        fs::write(&dest, b"old")?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
        let (temp, mut file) = create_temp_in_dir(dir.path())?;
        file.write_all(b"new")?;
        temp.persist(&dest)?;
        assert_eq!(fs::metadata(&dest)?.permissions().mode() & 0o777, 0o600);
        let copy = copy_file_to_temp_verifying(&mut File::open(&dest)?, dir.path(), &sha(b"new"))?;
        let copied = copy.ok_or("no copy")?;
        assert_eq!(
            fs::metadata(&copied.path)?.permissions().mode() & 0o777,
            0o600
        );
        Ok(())
    }

    #[test]
    fn the_list_never_outgrows_what_peers_and_a_restart_accept() -> Result<()> {
        let mut state = PersistedState::new();
        for i in 0..MAX_TOMBSTONES {
            let entry = tombstone_entry(b"x", i as u64 + 1, PEER_A, &[(PEER_A, 2)]);
            state.entries.insert(format!("gone{i}"), rec(entry));
        }
        // A folder above the limit, where other names come first every time.
        for round in 0..3 {
            let mut scan = ScanResult {
                hit_file_limit: true,
                ..Default::default()
            };
            for i in 0..MAX_FILES {
                let file = ScannedFile {
                    sha256: sha(b"x"),
                    disk: DiskStamp {
                        size: 1,
                        mtime_secs: 1,
                        mtime_nanos: 0,
                    },
                    mtime_ms: 1000,
                };
                scan.files.insert(format!("r{round}-{i}"), file);
            }
            apply_local_scan(&mut state, PEER_A, scan, 5000);
        }
        assert!(state.entries.len() <= MAX_MANIFEST_ENTRIES);
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        save_state(&root, &state)?;
        assert_eq!(load_state(&root)?, state);
        Ok(())
    }
}

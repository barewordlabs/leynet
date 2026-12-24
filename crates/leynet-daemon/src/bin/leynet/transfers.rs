//! Files on their way, in both directions, so that a restart continues them.
//! The network's own job record holds the digest and receipt. This one adds
//! what only the client knows: paths, and where each incoming file goes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use leynet_host::{Error, Peer, TransferControl, TransferReceipt, identity::Id, mesh::Status};
use serde::{Deserialize, Serialize};

use crate::home::Home;
use crate::jobs::{Console, Event, file_channel};
use crate::node::Node;
use crate::serve::Call;
use crate::{Failure, Result};

const VERSION: u32 = 2;
const LIMIT: usize = 1024;
pub const MAX_FOLDER_DEPTH: usize = 8;
pub const MAX_FOLDER_FILES: usize = 256;
/// How long a finished offer is remembered, in case the sender asks again.
const REMEMBER: u64 = 7 * 24 * 3600;
/// How long an unfinished incoming file is kept after its last offer.
pub const STALE: u64 = 30 * 24 * 3600;

/// Keep a received file or folder segment inside the inbox and honest on screen.
pub fn file_name(name: &str) -> Option<&str> {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let device = ["CON", "PRN", "AUX", "NUL"]
        .iter()
        .any(|d| stem.eq_ignore_ascii_case(d))
        || stem.len() == 4
            && stem.is_char_boundary(3)
            && (stem[..3].eq_ignore_ascii_case("COM") || stem[..3].eq_ignore_ascii_case("LPT"))
            && stem.ends_with(|c: char| c.is_ascii_digit());
    let hidden = |c: char| {
        c.is_control()
            || "/\\:*?\"<>|".contains(c)
            || matches!(
                c,
                '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
    };
    (!name.is_empty()
        && name.len() <= 200
        && !device
        && !name.starts_with('.')
        && !name.ends_with(['.', ' '])
        && !name.contains(hidden))
    .then_some(name)
}

/// Validate a relative slash-separated folder path such as `photos/day1`.
pub fn folder_segments(folder: &str) -> Option<Vec<&str>> {
    if folder.is_empty()
        || folder.len() > 240
        || folder.starts_with('/')
        || folder.ends_with('/')
        || folder.contains('\\')
    {
        return None;
    }
    let parts: Vec<&str> = folder.split('/').collect();
    if parts.is_empty() || parts.len() > MAX_FOLDER_DEPTH {
        return None;
    }
    if parts.iter().all(|seg| file_name(seg).is_some()) {
        Some(parts)
    } else {
        None
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendItem {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// Expand file and directory arguments into a deterministic, symlink-safe send list.
pub fn collect_send_items(inputs: &[PathBuf]) -> Result<Vec<SendItem>> {
    let mut items = Vec::new();
    for input in inputs {
        let canonical = std::fs::canonicalize(input)?;
        if canonical.is_dir() {
            let root_name = canonical
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(file_name)
                .ok_or_else(|| {
                    Failure::Message(format!(
                        "Folder {} cannot be sent (hidden or unsupported name).",
                        input.display()
                    ))
                })?
                .to_owned();
            let before = items.len();
            walk_folder(&canonical, &[root_name], &mut items)?;
            if items.len() == before {
                return Err(Failure::Message(format!(
                    "Folder {} contains no files.",
                    input.display()
                )));
            }
        } else {
            canonical
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(file_name)
                .ok_or_else(|| {
                    Failure::Message(format!(
                        "{} cannot be sent (hidden or unsupported file name).",
                        input.display()
                    ))
                })?;
            if items.len() >= MAX_FOLDER_FILES {
                return Err(Failure::Message(format!(
                    "Too many files in one send (limit {MAX_FOLDER_FILES}). Archive the folder first."
                )));
            }
            items.push(SendItem {
                path: canonical,
                folder: None,
            });
        }
    }
    Ok(items)
}

fn walk_folder(dir: &Path, rel: &[String], out: &mut Vec<SendItem>) -> Result<()> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|e| e.file_name());
    let folder = rel.join("/");
    for entry in entries {
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(Failure::Message(format!(
                "Refusing symlink {} inside folder. Send regular files only.",
                path.display()
            )));
        }
        let seg = entry
            .file_name()
            .to_str()
            .and_then(file_name)
            .ok_or_else(|| {
                Failure::Message(format!(
                    "{} cannot be sent (hidden or unsupported name).",
                    path.display()
                ))
            })?
            .to_owned();
        if ft.is_dir() {
            if rel.len() >= MAX_FOLDER_DEPTH {
                return Err(Failure::Message(format!(
                    "Folder depth exceeds {MAX_FOLDER_DEPTH} levels at {}. Archive it first.",
                    path.display()
                )));
            }
            let mut next = rel.to_vec();
            next.push(seg);
            walk_folder(&path, &next, out)?;
        } else if ft.is_file() {
            if out.len() >= MAX_FOLDER_FILES {
                return Err(Failure::Message(format!(
                    "Too many files in one send (limit {MAX_FOLDER_FILES}). Archive the folder first."
                )));
            }
            out.push(SendItem {
                path: std::fs::canonicalize(&path)?,
                folder: Some(folder.clone()),
            });
        } else {
            return Err(Failure::Message(format!(
                "Refusing non-regular file {} inside folder.",
                path.display()
            )));
        }
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sending {
    pub token: String,
    pub peer: String,
    pub device: String,
    pub path: PathBuf,
    pub size: u64,
    modified: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiving {
    token: String,
    peer: String,
    pub path: PathBuf,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<[u8; 32]>,
    #[serde(default)]
    discarded: bool,
    /// When the sender last offered it. Zero in version 1.
    #[serde(default)]
    offered: u64,
    finished: Option<u64>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    format_version: u32,
    sending: Vec<Sending>,
    receiving: Vec<Receiving>,
}

pub struct Transfers {
    file: PathBuf,
    record: Mutex<Record>,
    work: Mutex<Work>,
    released: tokio::sync::Notify,
}

/// Who is busy with which outgoing file, by token.
#[derive(Default)]
struct Work {
    active: BTreeSet<String>,
    /// Asked for by a command that has not reached them yet.
    queued: BTreeSet<String>,
    delivered: BTreeSet<String>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}
fn key(token: &str) -> String {
    format!("leynet.send.{token}")
}
impl Receiving {
    pub fn peer(&self) -> &str {
        &self.peer
    }
    pub fn id(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(self.peer.as_bytes());
        hash.update(self.token.as_bytes());
        format!("in-{}", hex::encode(&hash.finalize()[..6]))
    }
}
impl Sending {
    pub fn name(&self) -> &str {
        self.path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
    }
    pub fn display_name(&self) -> String {
        match &self.folder {
            Some(folder) => format!("{folder}/{}", self.name()),
            None => self.name().to_owned(),
        }
    }
    /// Enough of the token to type.
    pub fn short(&self) -> &str {
        &self.token[..8.min(self.token.len())]
    }
}

/// Marks a transfer as running until it is dropped.
struct Running<'a>(&'a Transfers, String);
impl Drop for Running<'_> {
    fn drop(&mut self) {
        if let Ok(mut work) = self.0.work.lock() {
            work.active.remove(&self.1);
        }
        self.0.released.notify_waiters();
    }
}
/// Keeps files for one command until it is dropped.
pub struct Queue<'a>(&'a Transfers, Vec<String>);
impl Drop for Queue<'_> {
    fn drop(&mut self) {
        if let Ok(mut work) = self.0.work.lock() {
            for token in &self.1 {
                work.queued.remove(token);
            }
        }
    }
}

/// Remove the partial of an offer that is not being received. Never touches a
/// published file.
fn remove_partial(entry: &Receiving) -> Result<()> {
    let Some(digest) = entry.digest else {
        return Ok(());
    };
    let path = TransferControl::partial_path(Id::parse(&entry.peer)?, &entry.path, &digest)?;
    let parent = path.parent().ok_or(Error::Configuration)?;
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.len() > entry.size || parent.canonicalize()? != parent {
        return Err(Error::Denied.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
            return Err(Error::Denied.into());
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)?;
    file.try_lock().map_err(|_| Error::State)?;
    std::fs::remove_file(&path)?;
    Ok(())
}
impl Record {
    /// Forget incoming files whose sender has not come back for a long time.
    fn expire(&mut self) {
        self.receiving.retain(|r| {
            r.finished.is_some()
                || now().saturating_sub(r.offered) < STALE
                || remove_partial(r).is_err()
        });
    }
}

impl Transfers {
    /// Call while holding the network, so that no other process writes this.
    pub fn open(home: &Home) -> Result<Self> {
        let file = home.path().join("transfers.json");
        let mut record = match std::fs::read(&file) {
            Ok(data) => serde_json::from_slice(&data)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Record {
                format_version: VERSION,
                ..Default::default()
            },
            Err(e) => return Err(e.into()),
        };
        match record.format_version {
            1 if record
                .receiving
                .iter()
                .all(|r| r.digest.is_none() && !r.discarded) => {}
            VERSION => {}
            _ => return Err("Unsupported version of the transfer list.".into()),
        }
        if record.receiving.len() > LIMIT
            || record.sending.len() > LIMIT
            || record
                .receiving
                .iter()
                .any(|r| r.discarded && r.finished.is_none())
        {
            return Err(Error::Configuration.into());
        }
        record.receiving.retain(|r| {
            r.finished
                .is_none_or(|at| now().saturating_sub(at) < REMEMBER)
        });
        for r in &mut record.receiving {
            if r.offered == 0 {
                r.offered = now();
            }
        }
        Ok(Self {
            file,
            record: Mutex::new(record),
            work: Mutex::default(),
            released: Default::default(),
        })
    }
    fn lock(&self) -> Result<MutexGuard<'_, Record>> {
        Ok(self.record.lock().map_err(|_| Error::State)?)
    }
    /// Change the list and save it, or do neither.
    fn update<T>(&self, change: impl FnOnce(&mut Record) -> Result<T>) -> Result<T> {
        let mut record = self.lock()?;
        let mut next = Record {
            format_version: VERSION,
            sending: record.sending.clone(),
            receiving: record.receiving.clone(),
        };
        let result = change(&mut next)?;
        crate::home::replace(&self.file, &serde_json::to_vec(&next)?)?;
        *record = next;
        Ok(result)
    }

    pub fn sending(&self) -> Result<Vec<Sending>> {
        Ok(self.lock()?.sending.clone())
    }
    pub fn incoming(&self) -> Result<Vec<Receiving>> {
        let record = self.lock()?;
        let unfinished = record.receiving.iter().filter(|r| r.finished.is_none());
        Ok(unfinished.cloned().collect())
    }
    /// The unfinished transfers whose ID starts with any of these, or all.
    pub fn select(&self, ids: &[String]) -> Result<Vec<Sending>> {
        let all = self.sending()?;
        if ids.is_empty() {
            return Ok(all);
        }
        let mut found = Vec::new();
        for id in ids {
            let mut matches = all.iter().filter(|s| s.token.starts_with(id.as_str()));
            match (matches.next(), matches.next()) {
                (Some(entry), None) if id.len() >= 4 => found.push(entry.clone()),
                _ => {
                    return Err(Failure::Message(format!(
                        "No single transfer has the ID {id}. Run leynet transfers to list them."
                    )));
                }
            }
        }
        Ok(found)
    }

    /// Record a new transfer, or find the same one from before.
    pub fn plan(&self, peer: &Status, path: &Path, folder: Option<&str>) -> Result<Sending> {
        path.file_name()
            .and_then(|n| n.to_str())
            .and_then(file_name)
            .ok_or("This file name cannot be sent.")?;
        if let Some(rel) = folder
            && folder_segments(rel).is_none()
        {
            return Err("This folder path cannot be sent.".into());
        }
        let (size, modified) = version(path)?;
        let mut token = [0u8; 16];
        getrandom::fill(&mut token).map_err(|_| Error::Entropy)?;
        self.update(|record| {
            if let Some(old) = record.sending.iter().find(|s| {
                s.peer == peer.id
                    && s.path == path
                    && s.folder.as_deref() == folder
                    && (s.size, s.modified) == (size, modified)
            }) {
                return Ok(old.clone());
            }
            if record.sending.len() >= LIMIT {
                return Err("Too many transfers are unfinished. Cancel some first.".into());
            }
            let entry = Sending {
                token: hex::encode(token),
                peer: peer.id.clone(),
                device: peer.name.clone(),
                path: path.to_owned(),
                size,
                modified,
                folder: folder.map(str::to_owned),
            };
            record.sending.push(entry.clone());
            Ok(entry)
        })
    }

    /// Where an offered file goes. The same offer always gets the same place,
    /// also after a restart, so that it continues.
    pub fn target(
        &self,
        inbox: &Path,
        peer: Id,
        token: &str,
        name: &str,
        size: u64,
        max_pending: u64,
    ) -> Result<PathBuf> {
        let peer = peer.text();
        self.update(|record| {
            let known = |r: &&Receiving| r.peer == peer && r.token == token;
            if let Some(old) = record.receiving.iter().find(known).cloned() {
                if old.discarded {
                    return Err("The recipient discarded this transfer. Cancel it before sending a new copy.".into());
                }
                // A finished file only needs its receipt repeated.
                let arrived = old.finished.is_some() && old.path.is_file();
                if !arrived && old.path.parent() != Some(inbox) {
                    return Err("The inbox has changed. Restore the original inbox or cancel the old transfer and send again.".into());
                }
                if old.size != size {
                    return Err(Error::Packet.into());
                }
                for r in record.receiving.iter_mut().filter(|r| r.path == old.path) {
                    r.offered = now();
                }
                return Ok(old.path);
            }
            record.expire();
            let reserved = record.receiving.iter()
                .filter(|r| r.finished.is_none())
                .try_fold(size, |sum, r| sum.checked_add(r.size));
            if reserved.is_none_or(|total| total > max_pending) {
                return Err("The recipient has too many pending bytes. Finish or cancel an incoming file first.".into());
            }
            // One device must leave room for the others.
            let mut own = record.receiving.iter()
                .filter(|r| r.finished.is_none() && r.peer == peer)
                .map(|r| r.size)
                .peekable();
            if own.peek().is_some()
                && own.fold(size, u64::saturating_add) > max_pending / 2
            {
                return Err("The recipient has too many unfinished files from this device. Finish or cancel one first.".into());
            }
            if record.receiving.len() >= LIMIT {
                let oldest = record.receiving.iter().position(|r| r.finished.is_some());
                record
                    .receiving
                    .remove(oldest.ok_or("Too many incoming files are unfinished.")?);
            }
            let (stem, extension) = match name.rsplit_once('.') {
                Some((stem, extension)) => (stem, format!(".{extension}")),
                None => (name, String::new()),
            };
            for n in 1..1000 {
                let path = inbox.join(if n == 1 {
                    name.to_owned()
                } else {
                    format!("{stem} ({n}){extension}")
                });
                if !record.receiving.iter().any(|r| !r.discarded && r.path == path)
                    && path.symlink_metadata().is_err()
                {
                    record.receiving.push(Receiving {
                        token: token.into(),
                        peer,
                        path: path.clone(),
                        size,
                        digest: None,
                        discarded: false,
                        offered: now(),
                        finished: None,
                    });
                    return Ok(path);
                }
            }
            Err("Too many files have this name.".into())
        })
    }
    pub fn bind_offer(&self, peer: Id, token: &str, digest: [u8; 32]) -> leynet_host::Result<()> {
        self.update(|r| {
            let entry = r
                .receiving
                .iter_mut()
                .find(|e| e.peer == peer.text() && e.token == token)
                .ok_or(Error::State)?;
            if entry.discarded || entry.digest.is_some_and(|old| old != digest) {
                return Err(Error::State.into());
            }
            entry.digest = Some(digest);
            Ok(())
        })
        .map_err(|_| Error::State)
    }
    /// Only idle receives may be discarded. Never unlink the published destination.
    pub fn discard(&self, id: &str) -> Result<bool> {
        self.update(|r| {
            let mut matches = r
                .receiving
                .iter()
                .enumerate()
                .filter(|(_, e)| e.finished.is_none() && e.id() == id);
            let (i, e) = matches
                .next()
                .ok_or("Unknown incoming transfer. Run leynet transfers.")?;
            if matches.next().is_some() {
                return Err(Error::State.into());
            }
            remove_partial(e)?;
            let cancelled = &mut r.receiving[i];
            cancelled.finished = Some(now());
            cancelled.discarded = true;
            Ok(cancelled.digest.is_some())
        })
    }
    /// Forget what no sender has asked about for a long time.
    pub fn tidy(&self) -> Result<()> {
        let stale =
            |r: &Receiving| r.finished.is_none() && now().saturating_sub(r.offered) >= STALE;
        if !self.lock()?.receiving.iter().any(stale) {
            return Ok(());
        }
        self.update(|record| {
            record.expire();
            Ok(())
        })
    }
    /// The unfinished file that this device offered under this token.
    pub fn offer(&self, peer: Id, token: &str) -> Result<Option<Receiving>> {
        let peer = peer.text();
        Ok(self
            .incoming()?
            .into_iter()
            .find(|r| r.peer == peer && r.token == token))
    }
    pub fn received(&self, peer: Id, token: &str) -> Result<()> {
        let peer = peer.text();
        self.update(|record| {
            for r in &mut record.receiving {
                if r.peer == peer && r.token == token {
                    r.finished = Some(now());
                }
            }
            Ok(())
        })
    }

    fn work(&self) -> Result<MutexGuard<'_, Work>> {
        Ok(self.work.lock().map_err(|_| Error::State)?)
    }
    /// None if someone else is sending this file.
    fn start(&self, token: &str) -> Result<Option<Running<'_>>> {
        let free = self.work()?.active.insert(token.to_owned());
        Ok(free.then(|| Running(self, token.to_owned())))
    }
    /// Wait until nobody else is sending this file.
    async fn claim(&self, token: &str) -> Result<Running<'_>> {
        loop {
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if let Some(running) = self.start(token)? {
                return Ok(running);
            }
            released.await;
        }
    }
    /// Reserve files for one command, so that nobody else starts them.
    pub fn queue(&self, entries: &[Sending]) -> Result<Queue<'_>> {
        let tokens: Vec<_> = entries.iter().map(|e| e.token.clone()).collect();
        self.work()?.queued.extend(tokens.iter().cloned());
        Ok(Queue(self, tokens))
    }
    /// Someone is sending this file or is about to.
    pub fn busy(&self, token: &str) -> Result<bool> {
        let work = self.work()?;
        Ok(work.active.contains(token) || work.queued.contains(token))
    }
}

/// Size and time of the last change, to notice a different file at the path.
fn version(path: &Path) -> Result<(u64, u64)> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(Failure::Message(format!(
            "{} is not a file.",
            path.display()
        )));
    }
    let modified = meta.modified()?.duration_since(UNIX_EPOCH);
    Ok((meta.len(), modified.map_or(0, |t| t.as_millis() as u64)))
}

/// Send one recorded file, from wherever it stopped. It stays on the list
/// until the other device has verified and saved it. False if there was
/// nothing left to do, because another command sent or cancelled it.
pub async fn deliver(node: &Node, entry: &Sending, console: &mut Console) -> Result<bool> {
    let _running = node.transfers.claim(&entry.token).await?;
    let _permit = node.outgoing.acquire().await.map_err(|_| Error::State)?;
    let listed = |s: &Sending| s.token == entry.token;
    if !node.transfers.lock()?.sending.iter().any(listed) {
        let sent = node.transfers.work()?.delivered.contains(&entry.token);
        let text = match sent {
            true => format!("\rSent {} to {}.", entry.display_name(), entry.device),
            false => format!("\r{} was cancelled.", entry.display_name()),
        };
        console.emit(Event::Note(text)).await?;
        return Ok(false);
    }
    let recovery = node.net.recovery();
    let id = Id::parse(&entry.peer)?;
    let channel = file_channel(&entry.token);
    let mut job = recovery
        .transfer(&key(&entry.token), id, &channel, &entry.path, None)
        .await?;
    let receipt = match job.receipt()? {
        // An earlier run finished but could not clean up.
        Some(receipt) => receipt,
        None => {
            if version(&entry.path).ok() != Some((entry.size, entry.modified)) {
                return Err(Failure::Message(format!(
                    "{} has changed or is gone. Run leynet cancel {} and send it again.",
                    entry.path.display(),
                    entry.short()
                )));
            }
            let peer = node.net.peer(id)?;
            let mut attempt = 0;
            loop {
                attempt += 1;
                match exchange(node, &peer, entry, &mut job, console).await {
                    Ok(receipt) => break receipt,
                    Err(e) if e.passing() && attempt < 5 => {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    };
    drop(job);
    recovery.retire(&key(&entry.token)).await?;
    node.transfers.update(|record| {
        record.sending.retain(|s| s.token != entry.token);
        Ok(())
    })?;
    {
        let mut work = node.transfers.work()?;
        if work.delivered.len() >= LIMIT {
            work.delivered.clear();
        }
        work.delivered.insert(entry.token.clone());
    }
    let from = match (u128::from(receipt.resumed_from) * 100).checked_div(u128::from(receipt.bytes))
    {
        Some(percent) if receipt.resumed_from > 0 => format!(", continued at {percent}%"),
        _ => String::new(),
    };
    let text = format!("\rSent {} to {}{from}.", entry.display_name(), entry.device);
    console.emit(Event::Note(text)).await?;
    Ok(true)
}

async fn exchange(
    node: &Node,
    peer: &Peer,
    entry: &Sending,
    job: &mut leynet_host::TransferJob,
    console: &mut Console,
) -> Result<TransferReceipt> {
    let offer = Call::Offer {
        name: entry.name().into(),
        size: entry.size,
        token: entry.token.clone(),
        folder: entry.folder.clone(),
    };
    node.ask(peer, &peer.status()?, &offer).await?;
    let control = TransferControl::default();
    let mut progress = control.progress();
    let work = job.run(&control, 1);
    tokio::pin!(work);
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            result = &mut work => return Ok(result?),
            _ = timer.tick() => {
                if progress.has_changed().unwrap_or(false) {
                    let now = *progress.borrow_and_update();
                    let name = entry.display_name();
                    console.emit(Event::Progress { name, bytes: now.bytes, total: now.total }).await?;
                }
            }
        }
    }
}

/// Tell the other device that a cancelled file is not coming, so that it frees
/// the space. False if it cannot be reached now.
pub async fn withdraw(node: &Node, entry: &Sending) -> bool {
    let tell = async {
        let peer = node.net.peer(Id::parse(&entry.peer)?)?;
        let call = Call::Withdraw {
            token: entry.token.clone(),
        };
        node.ask(&peer, &peer.status()?, &call).await
    };
    tokio::time::timeout(Duration::from_secs(6), tell)
        .await
        .is_ok_and(|told| told.is_ok())
}

/// Forget an unfinished transfer.
pub async fn cancel(node: &Node, entry: &Sending) -> Result<()> {
    let _running = node
        .transfers
        .start(&entry.token)?
        .ok_or("That file is on its way now. Stop leynet up first.")?;
    match node.net.recovery().abandon(&key(&entry.token)).await {
        // It never started, or it finished without cleaning up.
        Ok(()) | Err(Error::State) => {}
        Err(e) => return Err(e.into()),
    }
    node.transfers.update(|record| {
        record.sending.retain(|s| s.token != entry.token);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client's own files as version 1 writes them. Keep this text when a
    /// later version adds another.
    #[test]
    fn files_of_version_1_open() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let write = |name, text| std::fs::write(folder.path().join(name), text);
        write(
            "settings.json",
            r#"{"format_version":1,"meeting":"meet.example.com","lan":false,"stun":null,"offline_hours":24}"#,
        )?;
        write(
            "transfers.json",
            r#"{"format_version":1,"sending":[{"token":"00112233445566778899aabbccddeeff","peer":"0011223344556677","device":"laptop","path":"/tmp/photo.jpg","size":7,"modified":1766400000000}],"receiving":[{"token":"ffeeddccbbaa99887766554433221100","peer":"0011223344556677","path":"/tmp/inbox/a.txt","size":5,"finished":null}]}"#,
        )?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let settings = home.settings()?;
        assert_eq!(settings.meeting.as_deref(), Some("meet.example.com"));
        assert_eq!(settings.offline_hours, 24);
        let transfers = Transfers::open(&home)?;
        let found = transfers.select(&["0011".into()])?;
        assert_eq!((found[0].name(), found[0].size), ("photo.jpg", 7));
        assert_eq!(transfers.incoming()?[0].path, Path::new("/tmp/inbox/a.txt"));
        let file = folder.path().join("transfers.json");
        let read_version = || -> Result<u32> {
            Ok(serde_json::from_slice::<Record>(&std::fs::read(&file)?)?.format_version)
        };
        assert_eq!(read_version()?, 1);
        assert!(!transfers.discard(&transfers.incoming()?[0].id())?);
        assert_eq!(read_version()?, 2);
        let restored = Transfers::open(&home)?;
        assert!(restored.incoming()?.is_empty());
        assert_eq!(restored.sending()?.len(), 1);
        write(
            "transfers.json",
            r#"{"format_version":3,"sending":[],"receiving":[]}"#,
        )?;
        assert!(Transfers::open(&home).is_err());
        Ok(())
    }

    /// Space that senders reserve comes back without anyone's help, and one
    /// device cannot take all of it.
    #[test]
    fn abandoned_offers_expire_and_one_device_leaves_room() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let inbox = folder.path().canonicalize()?.join("inbox");
        std::fs::create_dir(&inbox)?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let (one, two) = (Id::from_bytes([1; 8]), Id::from_bytes([2; 8]));
        let transfers = Transfers::open(&home)?;
        let take = |peer, token, size| transfers.target(&inbox, peer, token, "a", size, 100);
        // A single file may be large. More of them have to share.
        take(one, "big", 80)?;
        assert!(take(one, "more", 1).is_err());
        assert!(take(two, "other", 21).is_err());
        take(two, "other", 20)?;
        let digest = [7; 32];
        transfers.bind_offer(one, "big", digest)?;
        let entry = transfers.offer(one, "big")?.ok_or(Error::State)?;
        let partial = TransferControl::partial_path(one, &entry.path, &digest)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(&partial)?;
        let age = |days: u64| -> Result<()> {
            for r in &mut transfers.lock()?.receiving {
                r.offered = now() - days * 24 * 3600;
            }
            transfers.tidy()
        };
        age(29)?;
        assert!(partial.exists() && transfers.incoming()?.len() == 2);
        // Another offer of the same file starts the time again.
        take(one, "big", 80)?;
        age(31)?;
        assert!(!partial.exists() && transfers.incoming()?.is_empty());
        assert!(Transfers::open(&home)?.incoming()?.is_empty());
        take(two, "later", 100)?;
        assert!(transfers.offer(one, "later")?.is_none());
        Ok(())
    }

    /// A finished file is acknowledged again even if the inbox changed since.
    #[test]
    fn a_repeated_offer_of_a_finished_file_needs_no_inbox() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let (first, second) = (folder.path().join("x"), folder.path().join("y"));
        std::fs::create_dir(&first)?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let peer = Id::from_bytes([1; 8]);
        let transfers = Transfers::open(&home)?;
        let path = transfers.target(&first, peer, "t", "a", 4, 100)?;
        assert!(transfers.target(&second, peer, "t", "a", 4, 100).is_err());
        std::fs::write(&path, "done")?;
        transfers.received(peer, "t")?;
        assert_eq!(transfers.target(&second, peer, "t", "a", 4, 100)?, path);
        std::fs::remove_file(&path)?;
        assert!(transfers.target(&second, peer, "t", "a", 4, 100).is_err());
        Ok(())
    }

    #[test]
    fn offers_keep_their_place_across_restarts_and_never_overwrite() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let inbox = folder.path().join("inbox");
        std::fs::create_dir(&inbox)?;
        std::fs::write(inbox.join("a.txt"), "kept")?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        let (one, two) = (Id::from_bytes([1; 8]), Id::from_bytes([2; 8]));
        let transfers = Transfers::open(&home)?;
        let first = transfers.target(&inbox, one, "t1", "a.txt", 5, 20)?;
        assert_eq!(first, inbox.join("a (2).txt"));
        let transfers = Transfers::open(&home)?;
        assert_eq!(transfers.target(&inbox, one, "t1", "a.txt", 5, 20)?, first);
        assert!(transfers.target(&inbox, one, "t1", "a.txt", 6, 20).is_err());
        assert!(transfers.target(&inbox, one, "over", "b", 16, 20).is_err());
        assert_eq!(transfers.target(&inbox, one, "t1", "a.txt", 5, 5)?, first);
        let next = transfers.target(&inbox, one, "t2", "a.txt", 5, 20)?;
        assert_eq!(next, inbox.join("a (3).txt"));
        // Another device cannot claim an offer by repeating its token.
        assert_ne!(transfers.target(&inbox, two, "t1", "a.txt", 5, 20)?, first);
        transfers.received(one, "t1")?;
        assert_eq!(transfers.incoming()?.len(), 2);
        // Finished offers make room, unfinished ones do not disappear.
        let mut record = transfers.lock()?;
        while record.receiving.len() < LIMIT {
            let mut filler = record.receiving[1].clone();
            filler.token = format!("fill{}", record.receiving.len());
            filler.path = inbox.join(&filler.token);
            record.receiving.push(filler);
        }
        drop(record);
        transfers.target(&inbox, one, "new", "b", 1, u64::MAX)?;
        assert!(
            transfers
                .target(&inbox, one, "newer", "c", 1, u64::MAX)
                .is_err()
        );
        Ok(())
    }
}

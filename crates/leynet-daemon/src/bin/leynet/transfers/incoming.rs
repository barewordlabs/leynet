//! Files that come from other devices. Each one keeps its place in the inbox from the
//! first offer on, and gets its name once all of it is there.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use leynet_host::{Error, TransferControl, identity::Id};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tokio::time::Instant;

use super::{Change, List, Offer, State, Transfers, folder_segments, now};
use crate::sync::{self, Promise, Refusal, Safe, Temp, folded};
use crate::{Failure, Result};

/// Incoming files that are not complete.
const MAX_RECEIVING: usize = 1024;
/// Those that are, and that their sender may ask about once more.
const MAX_RECEIVED: usize = 4 * MAX_RECEIVING;
/// How long a finished offer is remembered, in case the sender asks again.
const REMEMBER: u64 = 7 * 24 * 3600;
/// How long an unfinished incoming file is kept after its last offer.
pub const STALE: u64 = 30 * 24 * 3600;
/// How long a file is refused that the disk did not take although it seems to have
/// room.
const PAUSE: Duration = Duration::from_secs(600);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiving {
    pub(super) token: String,
    pub(super) peer: String,
    pub path: PathBuf,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) digest: Option<[u8; 32]>,
    #[serde(default)]
    pub(super) discarded: bool,
    /// When the sender last offered it. Zero in version 1.
    #[serde(default)]
    offered: u64,
    finished: Option<u64>,
    /// What the file gets once it is complete.
    #[serde(default)]
    modified: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    executable: bool,
    /// It came with its content. If it is not finished, a crash has left it, and there
    /// is nothing to continue.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    whole: bool,
    /// How many of its folders are only there because of this file, or of others
    /// that are not complete either.
    #[serde(default, skip_serializing_if = "is_zero")]
    made: usize,
}
fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Incoming files, also those that have arrived and that their sender may ask about
/// once more.
#[derive(Default)]
pub struct Incoming {
    /// In the order in which they were offered, and then in which they arrived.
    pub(super) all: BTreeMap<u64, Receiving>,
    next: u64,
    /// Where the offer of a device with a token is in there.
    offers: HashMap<(String, String), u64>,
    unfinished: BTreeSet<u64>,
    /// By device.
    finished: BTreeMap<String, BTreeSet<u64>>,
    /// Their paths without regard to case, and how many have each.
    places: HashMap<String, usize>,
}

/// What stands for a path on every disk.
fn place_of(path: &Path) -> String {
    folded(&path.to_string_lossy())
}

impl Incoming {
    fn get(&self, peer: &str, token: &str) -> Option<&Receiving> {
        let at = self.offers.get(&(peer.to_owned(), token.to_owned()))?;
        self.all.get(at)
    }
    pub(super) fn contains(&self, peer: &str, token: &str) -> bool {
        self.get(peer, token).is_some()
    }
    /// Looks through the list that an earlier run has left.
    pub(super) fn renew(&mut self) -> Result<()> {
        if self.all.len() > MAX_RECEIVED + MAX_RECEIVING
            || self
                .all
                .values()
                .any(|r| r.discarded && r.finished.is_none())
        {
            return Err(Error::Configuration.into());
        }
        let old = |at: u64| now().saturating_sub(at) >= REMEMBER;
        let old = self.all.values().filter(|r| r.finished.is_some_and(old));
        let old: Vec<_> = old.map(|r| (r.peer.clone(), r.token.clone())).collect();
        for (peer, token) in old {
            self.remove(&peer, &token);
        }
        for r in self.all.values_mut().filter(|r| r.offered == 0) {
            r.offered = now();
        }
        Ok(())
    }
    pub(super) fn put(&mut self, entry: Receiving) {
        let old = self.remove(&entry.peer, &entry.token);
        let at = match old.filter(|_| entry.finished.is_none()) {
            Some(at) => at,
            None => {
                self.next += 1;
                self.next
            }
        };
        match entry.finished {
            None => drop(self.unfinished.insert(at)),
            Some(_) => {
                let own = self.finished.entry(entry.peer.clone()).or_default();
                own.insert(at);
            }
        }
        if !entry.discarded {
            *self.places.entry(place_of(&entry.path)).or_default() += 1;
        }
        let key = (entry.peer.clone(), entry.token.clone());
        self.offers.insert(key, at);
        self.all.insert(at, entry);
    }
    pub(super) fn remove(&mut self, peer: &str, token: &str) -> Option<u64> {
        let at = self.offers.remove(&(peer.to_owned(), token.to_owned()))?;
        let entry = self.all.remove(&at)?;
        self.unfinished.remove(&at);
        if let Some(own) = self.finished.get_mut(peer) {
            own.remove(&at);
            if own.is_empty() {
                self.finished.remove(peer);
            }
        }
        let place = place_of(&entry.path);
        if !entry.discarded
            && let Some(count) = self.places.get_mut(&place)
        {
            *count -= 1;
            if *count == 0 {
                self.places.remove(&place);
            }
        }
        Some(at)
    }
    fn unfinished(&self) -> impl Iterator<Item = &Receiving> {
        self.unfinished.iter().filter_map(|at| self.all.get(at))
    }
    /// The oldest ones that have arrived, if there is no room for so many more. They
    /// come from the device with the most, so that nobody makes this one forget what
    /// others may still ask about.
    fn surplus(&self, more: usize) -> Vec<Change> {
        let mut counts: BTreeMap<_, _> = self
            .finished
            .iter()
            .map(|(p, all)| (p, all.len()))
            .collect();
        let known: usize = counts.values().sum();
        for _ in 0..(known + more).saturating_sub(MAX_RECEIVED) {
            let most = counts.values_mut().max();
            most.into_iter()
                .for_each(|count| *count = count.saturating_sub(1));
        }
        let oldest = self.finished.iter().flat_map(|(peer, all)| {
            let keep = counts.get(peer).copied().unwrap_or(0);
            all.iter().take(all.len() - keep)
        });
        let oldest = oldest.filter_map(|at| self.all.get(at));
        oldest.map(Receiving::forgotten).collect()
    }
    /// Whether a device may send so many more bytes at the moment. They are for one
    /// file that takes some time, or for small ones that are finished at once.
    fn check_room(&self, peer: &str, size: u64, whole: bool, max_pending: u64) -> Result<()> {
        let (mut bytes, mut own_bytes) = (size, size);
        let (mut count, mut own) = (0, 0);
        for r in self.unfinished() {
            let mine = r.peer == peer;
            bytes = bytes.saturating_add(r.size);
            own_bytes = own_bytes.saturating_add(if mine { r.size } else { 0 });
            count += usize::from(!r.whole);
            own += usize::from(!r.whole && mine);
        }
        if bytes > max_pending {
            return Err("The recipient has too many pending bytes. Finish or cancel an incoming file first.".into());
        }
        // One device must leave room for the others.
        let too_many = !whole && own >= MAX_RECEIVING / 2;
        if own_bytes > size && own_bytes > max_pending / 2 || too_many {
            return Err("The recipient has too many unfinished files from this device. Finish or cancel one first.".into());
        }
        if !whole && count >= MAX_RECEIVING {
            return Err("Too many incoming files are unfinished.".into());
        }
        Ok(())
    }
    /// A path in a folder that nothing has and nobody else waits for.
    fn free_path(&self, folder: &Path, name: &str, taken: &HashSet<String>) -> Result<PathBuf> {
        let (stem, extension) = match name.rsplit_once('.') {
            Some((stem, extension)) => (stem, format!(".{extension}")),
            None => (name, String::new()),
        };
        let mut paths = (1..1000).map(|n| {
            folder.join(match n {
                1 => name.to_owned(),
                n => format!("{stem} ({n}){extension}"),
            })
        });
        let free = |path: &PathBuf| {
            let place = place_of(path);
            !self.places.contains_key(&place)
                && !taken.contains(&place)
                && path.symlink_metadata().is_err()
        };
        Ok(paths.find(free).ok_or("Too many files have this name.")?)
    }
    /// How many of the folders of a file are only there because of files that are
    /// not complete, if `made` of them did not exist before.
    fn made(&self, path: &Path, made: usize) -> usize {
        let new = self.unfinished().filter(|r| r.made > 0);
        let new = new.filter_map(|r| r.path.ancestors().nth(r.made));
        let below = |top: &Path| Some(path.strip_prefix(top).ok()?.components().count());
        new.filter_map(below).fold(made, usize::max)
    }
}

impl Receiving {
    pub fn peer(&self) -> &str {
        &self.peer
    }
    pub fn id(&self) -> String {
        let mut hash = sha2::Sha256::new();
        hash.update(self.peer.as_bytes());
        hash.update(self.token.as_bytes());
        format!("in-{}", hex::encode(&hash.finalize()[..6]))
    }
    fn new(peer: &str, offer: &Offer, path: PathBuf) -> Self {
        Self {
            token: offer.token.clone(),
            peer: peer.to_owned(),
            path,
            size: offer.size,
            digest: None,
            discarded: false,
            offered: now(),
            finished: None,
            modified: offer.modified,
            executable: offer.executable,
            whole: false,
            made: 0,
        }
    }
    /// Whether this is about the same file, and somebody still wants it.
    fn check(&self, offer: &Offer) -> Result<()> {
        if self.discarded {
            return Err(
                "The recipient discarded this transfer. Cancel it before sending a new copy."
                    .into(),
            );
        }
        match self.size == offer.size {
            true => Ok(()),
            false => Err(Error::Packet.into()),
        }
    }
    /// Where a part of the file is.
    fn partial(&self) -> Option<PathBuf> {
        let peer = Id::parse(&self.peer).ok()?;
        TransferControl::partial_path(peer, &self.path, &self.digest?).ok()
    }
    /// Whether the file has its name, although the list does not say so. It gets that
    /// in the last step, and then the part is gone.
    fn is_in_place(&self) -> bool {
        let meta = self.path.symlink_metadata();
        let same = meta.is_ok_and(|meta| meta.is_file() && meta.len() == self.size);
        same && match self.whole {
            true => std::fs::read(&self.path)
                .is_ok_and(|text| self.digest == Some(sha2::Sha256::digest(text).into())),
            false => self.partial().is_some_and(|part| !part.exists()),
        }
    }
    /// Bytes that have not arrived yet.
    fn missing(&self) -> u64 {
        let length = |path: &Path| path.symlink_metadata().map_or(0, |meta| meta.len());
        let have = match self.finished {
            Some(_) => self.size,
            None => {
                let part = self.partial().map_or(0, |part| length(&part));
                part.max(length(&self.path))
            }
        };
        self.size.saturating_sub(have)
    }
    fn forgotten(&self) -> Change {
        Change::Forget {
            peer: self.peer.clone(),
            token: self.token.clone(),
        }
    }
}

/// Remove the partial of an offer that is not being received, and the folders that
/// were made for it. Never touches a published file.
fn remove_partial(entry: &Receiving) -> Result<()> {
    if let Some(digest) = entry.digest {
        let path = TransferControl::partial_path(Id::parse(&entry.peer)?, &entry.path, &digest)?;
        remove_plain(&path, entry.size)?;
    }
    remove_folders(&entry.path, entry.made);
    Ok(())
}

fn remove_plain(path: &Path, most: u64) -> Result<()> {
    let parent = path.parent().ok_or(Error::Configuration)?;
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    // Somebody can have made the folder in another case.
    let real = place_of(&parent.canonicalize()?);
    if !meta.is_file() || meta.len() > most || real != place_of(parent) {
        return Err(Error::Denied.into());
    }
    // On a drive without rights, such as one with exFAT, others may read it.
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
        return Err(Error::Denied.into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    file.try_lock().map_err(|_| Error::State)?;
    std::fs::remove_file(path)?;
    Ok(())
}

/// Removes the folders above a file, as long as nothing else is in them.
fn remove_folders(path: &Path, levels: usize) {
    let folders = path.ancestors().skip(1).take(levels);
    let _ = folders
        .map(std::fs::remove_dir)
        .take_while(|gone| gone.is_ok())
        .count();
}

fn is_blocked_dir_entry(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() || !meta.is_dir() {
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

/// The place of a folder strictly inside `inbox`. Only with `create` it exists
/// afterwards. Also tells how many folders that took.
fn folder_in(inbox: &Path, folder: Option<&str>, create: bool) -> Result<(PathBuf, usize)> {
    let homes = sync::Homes::new(crate::home::own_folders());
    folder_in_with_homes(inbox, folder, create, &homes)
}

fn folder_in_with_homes(
    inbox: &Path,
    folder: Option<&str>,
    create: bool,
    homes: &sync::Homes,
) -> Result<(PathBuf, usize)> {
    let escaped = || Err("The destination folder escaped the inbox.".into());
    let own_folder = || {
        Err(Failure::Message(format!(
            "That folder cannot receive files ({}).",
            sync::OWN
        )))
    };
    if inbox.canonicalize()? != inbox {
        return escaped();
    }
    if homes.hold(inbox) || sync::is_home(inbox) {
        return own_folder();
    }
    let blocked = |path: &Path| -> Result<()> {
        match is_blocked_dir_entry(&path.symlink_metadata()?) {
            true => Err("A file or symlink blocks that destination folder.".into()),
            false => Ok(()),
        }
    };
    let (mut current, mut made) = (inbox.to_owned(), 0);
    let Some(folder) = folder else {
        return Ok((current, made));
    };
    if homes.inside(inbox).covers(folder) {
        return own_folder();
    }
    let mut parts = folder_segments(folder)
        .ok_or("That folder name is not accepted.")?
        .into_iter();
    while let Some(part) = parts.next() {
        let next = current.join(part);
        if homes.hold(&next) || sync::is_home(&next) {
            return own_folder();
        }
        match next.symlink_metadata() {
            Ok(_) => {}
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            // Nothing below it can be in the way either.
            Err(_) if !create => {
                current.push(part);
                current.extend(parts);
                if homes.hold(&current) || sync::is_home(&current) {
                    return own_folder();
                }
                break;
            }
            Err(_) => match std::fs::create_dir(&next) {
                Ok(()) => made += 1,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    remove_folders(&next, made);
                    return Err(e.into());
                }
            },
        }
        blocked(&next)?;
        // Verify each canonicalized step stays a direct child of `current` inside
        // `inbox`. This blocks symlink/junction escapes while tolerating
        // case-preserving filesystems (macOS APFS, Windows NTFS) when an existing
        // directory differs in case.
        let next = next.canonicalize()?;
        if next.parent() != Some(current.as_path()) || !next.starts_with(inbox) {
            return escaped();
        }
        if homes.hold(&next) || sync::is_home(&next) {
            return own_folder();
        }
        current = next;
    }
    Ok((current, made))
}

/// The folder of a file in the inbox, as in an offer. That has the same form on every
/// system, but a path has not.
fn folder_of(inbox: &Path, path: &Path) -> Option<String> {
    let folder = path.parent()?.strip_prefix(inbox).ok()?;
    let parts: Option<Vec<_>> = folder.iter().map(|part| part.to_str()).collect();
    parts
        .map(|parts| parts.join("/"))
        .filter(|folder| !folder.is_empty())
}

/// What a device hears whose file does not fit. These begin alike, because no larger
/// file fits either.
pub const NO_ROOM: &str = "That device's disk has no room for it.";
pub const NO_ROOM_NOW: &str = "That device's disk has no room for it while other files arrive.";
pub const TOO_LARGE: &str = "That device's disk takes no files of this size.";

fn refusal(refusal: Refusal) -> Failure {
    match refusal {
        Refusal::NoRoom => NO_ROOM,
        Refusal::NotNow => NO_ROOM_NOW,
        Refusal::TooLarge => TOO_LARGE,
    }
    .into()
}

/// Whether a disk cannot take a file.
pub fn is_full(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(e.kind(), StorageFull | QuotaExceeded | FileTooLarge)
}

/// Gives a file that has arrived the time of its last change, and lets its owner run
/// it if that was so on the other device. This is a courtesy. Nobody else can read
/// it: only somebody at this device knows who else uses it, and can still allow that.
fn dress(entry: &Receiving) {
    if entry.executable
        && let Ok(file) = sync::open_nofollow_read(&entry.path)
        && file.metadata().is_ok_and(|meta| meta.is_file())
    {
        let _ = sync::set_mode(&file, 0o700);
    }
    // Lists of older versions do not have it.
    if entry.modified > 0 {
        sync::set_time_of(&entry.path, entry.modified);
    }
}

/// A small file on its way to its place.
struct Arrival<'a> {
    entry: Receiving,
    content: &'a [u8],
    /// It has arrived before.
    there: bool,
}

/// Writes the files and gives them their names, once all of them are on the disk.
/// Stops at the first one that does not work. Returns how many are in their places.
fn put_in_place(inbox: &Path, arrivals: &mut [Arrival]) -> (usize, Result<()>) {
    let (mut temps, mut done) = (Vec::with_capacity(arrivals.len()), Ok(()));
    for arrival in arrivals.iter_mut() {
        match arrival.there {
            true => temps.push(None),
            false => match write_part(inbox, arrival) {
                Ok(temp) => temps.push(Some(temp)),
                Err(e) => {
                    done = Err(e);
                    break;
                }
            },
        }
    }
    if let Err(e) = sync::settle_all(temps.iter_mut().flatten()) {
        return (0, Err(e.into()));
    }
    let (mut count, mut folders) = (0, BTreeSet::new());
    for (arrival, temp) in arrivals.iter().zip(&mut temps) {
        let path = &arrival.entry.path;
        if let Some(temp) = temp {
            if let Err(e) = temp.persist(path, None) {
                done = Err(e.into());
                break;
            }
            folders.extend(path.parent().map(Path::to_owned));
        }
        count += 1;
    }
    match sync::settle_names(&folders) {
        Ok(()) => (count, done),
        Err(e) => (0, Err(e.into())),
    }
}

/// Writes a small file next to its place.
fn write_part(inbox: &Path, Arrival { entry, content, .. }: &mut Arrival) -> Result<Temp> {
    let digest = entry.digest.ok_or(Error::State)?;
    let (_, made) = folder_in(inbox, folder_of(inbox, &entry.path).as_deref(), true)?;
    entry.made = made;
    let stage = TransferControl::partial_path(Id::parse(&entry.peer)?, &entry.path, &digest)?;
    // A crash can have left a part of it.
    remove_plain(&stage, entry.size)?;
    let (temp, mut file) = sync::create_temp_at(stage, true)?;
    file.write_all(content)?;
    if entry.executable {
        let _ = sync::set_mode(&file, 0o700);
    }
    if entry.modified > 0 {
        sync::set_time(&file, entry.modified);
    }
    Ok(temp)
}

impl List {
    /// Incoming files whose sender has not come back for a long time.
    fn expired(&self) -> Vec<Change> {
        let stale = |r: &&Receiving| now().saturating_sub(r.offered) >= STALE;
        let stale = self.incoming.unfinished().filter(stale);
        let gone = stale.filter(|r| remove_partial(r).is_ok());
        gone.map(Receiving::forgotten).collect()
    }
}

impl State {
    /// Whether the disk has just refused this file, whatever it says about its room.
    fn was_refused(&mut self, peer: &str, token: &str) -> bool {
        self.full.retain(|_, since| since.elapsed() < PAUSE);
        self.full.contains_key(&(peer.to_owned(), token.to_owned()))
    }

    /// Finds the place of a file that comes with its content.
    fn address<'a>(
        &self,
        inbox: &Path,
        peer: &str,
        (offer, content): (&Offer, &'a [u8]),
        taken: &HashSet<String>,
    ) -> Result<Arrival<'a>> {
        let old = self.list.incoming.get(peer, &offer.token);
        if let Some(old) = old {
            old.check(offer)?;
            if old.finished.is_some() {
                let (entry, there) = (old.clone(), true);
                return Ok(Arrival {
                    entry,
                    content,
                    there,
                });
            }
        }
        let (folder, _) = folder_in(inbox, offer.folder.as_deref(), false)?;
        // Something can have ended the last attempt at any moment.
        let same = |path: &Path| {
            use std::io::Read;
            let Ok(mut file) = sync::open_nofollow_read(path) else {
                return false;
            };
            let Ok(meta) = file.metadata() else {
                return false;
            };
            if !meta.is_file() || meta.len() != offer.size {
                return false;
            }
            let mut text = Vec::with_capacity(offer.size as usize + 1);
            (&mut file)
                .take(offer.size + 1)
                .read_to_end(&mut text)
                .is_ok()
                && text == content
        };
        let before = old.map(|old| &old.path);
        let before = before.filter(|path| path.parent() == Some(&*folder));
        let there = before.is_some_and(|path| same(path));
        let path = match before {
            Some(path) if there || path.symlink_metadata().is_err() => path.clone(),
            _ => self.list.incoming.free_path(&folder, &offer.name, taken)?,
        };
        let mut entry = Receiving::new(peer, offer, path);
        entry.digest = Some(sha2::Sha256::digest(content).into());
        entry.whole = true;
        Ok(Arrival {
            entry,
            content,
            there,
        })
    }
}

impl Transfers {
    pub fn incoming(&self) -> Result<Vec<Receiving>> {
        let state = self.state()?;
        Ok(state.list.incoming.unfinished().cloned().collect())
    }
    /// Where an offered file goes, with room for it on the disk. The same offer always
    /// gets the same place, also after a restart, so that it continues. Nothing is
    /// there before the sender begins.
    pub fn target(
        &self,
        inbox: &Path,
        peer: Id,
        offer: &Offer,
        max_pending: u64,
    ) -> Result<(PathBuf, Option<Promise>)> {
        let peer = peer.text();
        let mut state = self.state()?;
        let refused = state.was_refused(&peer, &offer.token);
        // Nothing is written yet that would be lost without this record.
        let safe = Safe::Later;
        let mut entry = match state.list.incoming.get(&peer, &offer.token) {
            Some(old) => {
                old.check(offer)?;
                // A finished file only needs its receipt repeated.
                let arrived = old.finished.filter(|_| old.path.is_file());
                if arrived.is_none() && !old.path.starts_with(inbox) {
                    return Err("The inbox has changed. Restore the original inbox or cancel the old transfer and send again.".into());
                }
                Receiving {
                    offered: now(),
                    finished: arrived,
                    ..old.clone()
                }
            }
            None => {
                let expired = state.list.expired();
                state.save(expired, safe)?;
                let incoming = &state.list.incoming;
                incoming.check_room(&peer, offer.size, false, max_pending)?;
                let (folder, _) = folder_in(inbox, offer.folder.as_deref(), false)?;
                let path = incoming.free_path(&folder, &offer.name, &HashSet::new())?;
                Receiving::new(&peer, offer, path)
            }
        };
        let promise = match entry.missing() {
            0 => None,
            _ if refused => return Err(NO_ROOM.into()),
            missing => {
                let promise = sync::room_on(inbox).promise(inbox, offer.size, missing);
                Some(promise.map_err(refusal)?)
            }
        };
        if entry.finished.is_none() {
            (entry.modified, entry.executable) = (offer.modified, offer.executable);
        }
        let path = entry.path.clone();
        let mut changes = state.list.incoming.surplus(0);
        changes.push(Change::Receive(entry));
        state.save(changes, safe)?;
        Ok((path, promise))
    }
    /// The sender is there, and says what the file contains. Only now it gets its
    /// folder.
    pub fn bind_offer(&self, inbox: &Path, peer: Id, token: &str, digest: [u8; 32]) -> Result<()> {
        let mut state = self.state()?;
        let incoming = &state.list.incoming;
        let old = incoming.get(&peer.text(), token).ok_or(Error::State)?;
        if old.discarded || old.digest.is_some_and(|old| old != digest) {
            return Err(Error::State.into());
        }
        let mut bound = Receiving {
            digest: Some(digest),
            ..old.clone()
        };
        if old.finished.is_none() {
            let (_, made) = folder_in(inbox, folder_of(inbox, &old.path).as_deref(), true)?;
            bound.made = incoming.made(&old.path, made);
        }
        // The partial file comes after this.
        state.save(vec![Change::Receive(bound)], Safe::InOrder)
    }
    /// An attempt has ended without the whole file. What has arrived stays for the
    /// next one, unless that is nothing, or the disk is full. Then others need the
    /// room more.
    pub fn stopped(&self, inbox: &Path, peer: Id, token: &str, full: bool) -> Result<()> {
        let mut state = self.state()?;
        let from = peer.text();
        let old = state.list.incoming.get(&from, token);
        let Some(old) = old.filter(|old| old.finished.is_none()).cloned() else {
            return Ok(());
        };
        let nothing = old.missing() == old.size;
        if !full && !nothing {
            return Ok(());
        }
        // Otherwise another attempt goes on with it already.
        let gone = remove_partial(&old).is_ok();
        if gone
            && full
            && sync::room_on(inbox)
                .promise(inbox, old.size, old.size)
                .is_ok()
        {
            // Something else than the free space is the limit.
            state.full.insert((from, token.to_owned()), Instant::now());
        }
        Ok(())
    }
    /// Saves small files that came together with their contents. Returns the paths
    /// of those that are in their places now, from the first one on, and whether each
    /// of them is new there. Fails if there are none.
    pub fn unpack(
        &self,
        inbox: &Path,
        peer: Id,
        files: &[Offer],
        mut data: &[u8],
        max_pending: u64,
    ) -> Result<Vec<(PathBuf, bool)>> {
        let from = peer.text();
        let mut contents = Vec::with_capacity(files.len());
        for file in files {
            let size = usize::try_from(file.size).map_err(|_| Error::Packet)?;
            let (content, rest) = data.split_at_checked(size).ok_or(Error::Packet)?;
            contents.push(content);
            data = rest;
        }
        if files.is_empty() || !data.is_empty() {
            return Err(Error::Packet.into());
        }
        let (mut arrivals, _promise) = {
            let mut state = self.state()?;
            let (mut arrivals, mut taken) =
                (Vec::<Arrival>::with_capacity(files.len()), HashSet::new());
            for file in files.iter().zip(contents) {
                match state.address(inbox, &from, file, &taken) {
                    Ok(arrival) => {
                        taken.insert(place_of(&arrival.entry.path));
                        arrivals.push(arrival);
                    }
                    Err(e) if arrivals.is_empty() => return Err(e),
                    // The sender asks about this one next.
                    Err(_) => break,
                }
            }
            let new = || arrivals.iter().filter(|arrival| !arrival.there);
            let size = new().map(|arrival| arrival.entry.size).sum();
            let room = sync::room_on(inbox);
            let promise = match new().count() {
                0 => None,
                _ => {
                    let expired = state.list.expired();
                    state.save(expired, Safe::Later)?;
                    let incoming = &state.list.incoming;
                    incoming.check_room(&from, size, true, max_pending)?;
                    Some(room.promise(inbox, size, size).map_err(refusal)?)
                }
            };
            // Without this record a crash would leave parts that nobody knows.
            let new = new().map(|arrival| Change::Receive(arrival.entry.clone()));
            let mut changes = state.list.incoming.surplus(arrivals.len());
            changes.extend(new);
            state.save(changes, Safe::InOrder)?;
            (arrivals, promise)
        };
        let (count, done) = put_in_place(inbox, &mut arrivals);
        let mut state = self.state()?;
        let mut changes = Vec::with_capacity(arrivals.len());
        for (n, Arrival { entry, there, .. }) in arrivals.iter().enumerate() {
            if entry.finished.is_some() {
                continue;
            } else if n < count {
                changes.push(Change::Receive(Receiving {
                    finished: Some(now()),
                    ..entry.clone()
                }));
            } else if !there && entry.path.symlink_metadata().is_err() {
                remove_folders(&entry.path, entry.made);
                changes.push(entry.forgotten());
            }
        }
        state.save(changes, Safe::InOrder)?;
        match done {
            Err(e) if count == 0 => Err(e),
            _ => {
                let done = arrivals.into_iter().take(count);
                Ok(done
                    .map(|arrival| (arrival.entry.path, !arrival.there))
                    .collect())
            }
        }
    }
    /// Only idle receives may be discarded. Never unlink the published destination.
    pub fn discard(&self, id: &str) -> Result<bool> {
        let mut state = self.state()?;
        let matches = state.list.incoming.unfinished().filter(|r| r.id() == id);
        let mut matches: Vec<_> = matches.take(2).cloned().collect();
        let old = matches
            .pop()
            .ok_or("Unknown incoming transfer. Run leynet transfers.")?;
        if !matches.is_empty() {
            return Err(Error::State.into());
        }
        remove_partial(&old)?;
        let known = old.digest.is_some();
        let cancelled = Receiving {
            finished: Some(now()),
            discarded: true,
            ..old
        };
        state.save(vec![Change::Receive(cancelled)], Safe::InOrder)?;
        Ok(known)
    }
    /// Forget what no sender has asked about for a long time, and note what had
    /// arrived when something ended this program.
    pub fn tidy(&self) -> Result<()> {
        let mut state = self.state()?;
        let mut changes = state.list.expired();
        for entry in state.list.incoming.unfinished() {
            if entry.is_in_place() {
                dress(entry);
                changes.push(Change::Receive(Receiving {
                    finished: Some(now()),
                    ..entry.clone()
                }));
            } else if entry.whole && remove_partial(entry).is_ok() {
                changes.push(entry.forgotten());
            }
        }
        state.save(changes, Safe::InOrder)
    }
    /// The unfinished file that this device offered under this token.
    pub fn offer(&self, peer: Id, token: &str) -> Result<Option<Receiving>> {
        let state = self.state()?;
        let entry = state.list.incoming.get(&peer.text(), token);
        Ok(entry.filter(|r| r.finished.is_none()).cloned())
    }
    /// The whole file is in its place.
    pub fn received(&self, peer: Id, token: &str) -> Result<()> {
        let mut state = self.state()?;
        let entry = state.list.incoming.get(&peer.text(), token);
        // After a repeated receipt it can have changed here already.
        let Some(entry) = entry.filter(|entry| entry.finished.is_none()) else {
            return Ok(());
        };
        dress(entry);
        let finished = Receiving {
            finished: Some(now()),
            ..entry.clone()
        };
        state.save(vec![Change::Receive(finished)], Safe::InOrder)
    }
}

#[cfg(test)]
mod tests {
    use super::super::version;
    use super::*;
    use crate::home::Home;
    use crate::sync::MAX_DEPTH;

    const ONE: [u8; 8] = [1; 8];
    const TWO: [u8; 8] = [2; 8];
    fn offer(token: &str, name: &str, size: u64) -> Offer {
        Offer {
            name: name.into(),
            size,
            token: token.into(),
            folder: None,
            modified: 1_000_000_000_000,
            executable: false,
        }
    }
    /// A home and an inbox.
    fn inbox() -> Result<(tempfile::TempDir, Home, PathBuf)> {
        let folder = tempfile::tempdir()?;
        let inbox = folder.path().canonicalize()?.join("inbox");
        std::fs::create_dir(&inbox)?;
        let home = Home::locate(Some(folder.path().to_owned()))?;
        Ok((folder, home, inbox))
    }
    /// Everything in a folder, also what is hidden.
    fn everything(root: &Path) -> Vec<String> {
        let (mut found, mut folders) = (Vec::new(), vec![root.to_owned()]);
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).expect("folder").flatten() {
                let path = entry.path();
                let name = path.strip_prefix(root).expect("inside");
                found.push(name.to_string_lossy().replace('\\', "/"));
                if path.is_dir() {
                    folders.push(path);
                }
            }
        }
        found.sort();
        found
    }

    #[test]
    fn a_folder_of_the_inbox_never_leads_out_of_it() -> Result<()> {
        let (_folder, _, inbox) = inbox()?;
        // What an offer said comes back from the path that it led to.
        for folder in [None, Some("a"), Some("photos/day1/a")] {
            let (place, _) = folder_in(&inbox, folder, false)?;
            assert_eq!(folder_of(&inbox, &place.join("x")).as_deref(), folder);
        }
        // On case-insensitive filesystems (macOS APFS, Windows NTFS), `photos`
        // resolves to `Photos` on disk; elsewhere it is created as a sibling. In
        // both cases it must remain strictly inside `inbox`.
        std::fs::create_dir(inbox.join("Photos"))?;
        let (place, made) = folder_in(&inbox, Some("photos/day1/a"), false)?;
        assert!(place.starts_with(&inbox) && place.ends_with("day1/a"));
        assert_eq!((made, everything(&inbox)), (0, vec!["Photos".to_owned()]));
        let (same, made) = folder_in(&inbox, Some("photos/day1/a"), true)?;
        let exact = !inbox.join("PHOTOS").exists();
        assert_eq!((&same, made), (&place, if exact { 3 } else { 2 }));
        assert!(place.is_dir());
        assert_eq!(folder_in(&inbox, None, true)?, (inbox.clone(), 0));

        std::fs::write(inbox.join("blocked"), b"x")?;
        let bad = |folder: &str| {
            let refused = |create| folder_in(&inbox, Some(folder), create).is_err();
            assert!(refused(false) && refused(true), "{folder}");
        };
        bad("blocked/sub");
        bad("../outside");
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir()?;
            std::os::unix::fs::symlink(outside.path(), inbox.join("escape"))?;
            std::os::unix::fs::symlink(inbox.join("Photos"), inbox.join("alias"))?;
            bad("escape/sub");
            bad("alias/sub");
            assert!(everything(outside.path()).is_empty());
        }

        // An inbox or any subdirectory inside it that is a LeyNet home must be refused.
        let embedded = Home::locate(Some(inbox.join("owner-home")))?;
        embedded.create_member(None, None, false, false)?;
        let homes = sync::Homes::new(vec![
            embedded.path().to_owned(),
            inbox.join("future-home/profile"),
        ]);
        for (root, sub) in [
            (embedded.path(), None),
            (inbox.as_path(), Some("owner-home")),
            (inbox.as_path(), Some("owner-home/profiles/work")),
            (inbox.as_path(), Some("future-home/profile")),
            (inbox.as_path(), Some("future-home/profile/nested")),
        ] {
            for create in [false, true] {
                let err = folder_in_with_homes(root, sub, create, &homes)
                    .err()
                    .ok_or("expected LeyNet home refusal")?
                    .to_string();
                assert!(err.contains(sync::OWN), "{sub:?} (create={create}): {err}");
            }
        }
        Ok(())
    }

    /// Before, each offer made its folders, also those that were refused.
    #[test]
    fn an_offer_alone_leaves_nothing_on_the_disk() -> Result<()> {
        let (_folder, home, inbox) = inbox()?;
        let transfers = Transfers::open(&home)?;
        let one = Id::from_bytes(ONE);
        let nested = |n: usize| Offer {
            folder: Some(format!("{n}/a/b/c/d/e/f/g")),
            ..offer(&format!("t{n}"), "x", 1)
        };
        let offers = (0..1500).map(|n| transfers.target(&inbox, one, &nested(n), 1 << 40));
        let taken = offers.filter(Result::is_ok).count();
        assert_eq!((taken, everything(&inbox).len()), (MAX_RECEIVING / 2, 0));

        // The folders come once the sender begins, and go with the file.
        transfers.bind_offer(&inbox, one, "t0", [7; 32])?;
        assert_eq!(everything(&inbox).len(), 8);
        let shared = Offer {
            folder: Some("0/a/z".into()),
            ..offer("shared", "y", 1)
        };
        let id = |token: &str| -> Result<String> {
            Ok(transfers.offer(one, token)?.ok_or("an offer")?.id())
        };
        transfers.discard(&id("t1")?)?;
        transfers.target(&inbox, one, &shared, 1 << 40)?;
        transfers.bind_offer(&inbox, one, "shared", [8; 32])?;
        assert_eq!(everything(&inbox).len(), 9);
        transfers.discard(&id("t0")?)?;
        assert_eq!(everything(&inbox), ["0", "0/a", "0/a/z"]);
        transfers.discard(&id("shared")?)?;
        assert!(everything(&inbox).is_empty(), "whoever made them");

        // Nothing has arrived when the sender goes away.
        transfers.bind_offer(&inbox, one, "t2", [7; 32])?;
        let entry = transfers.offer(one, "t2")?.ok_or("an offer")?;
        let part = entry.partial().ok_or("a part")?;
        std::fs::write(&part, "")?;
        transfers.stopped(&inbox, one, "t2", false)?;
        assert!(everything(&inbox).is_empty());
        // The folder was there before, or somebody else uses it.
        std::fs::create_dir(inbox.join("3"))?;
        transfers.bind_offer(&inbox, one, "t3", [7; 32])?;
        transfers.discard(&id("t3")?)?;
        assert_eq!(everything(&inbox), ["3"]);
        Ok(())
    }

    #[test]
    fn a_file_without_room_is_refused_with_the_reason() -> Result<()> {
        let (_folder, home, inbox) = inbox()?;
        let transfers = Transfers::open(&home)?;
        let one = Id::from_bytes(ONE);
        let why = |offer: &Offer| match transfers.target(&inbox, one, offer, u64::MAX) {
            Ok(_) => String::new(),
            Err(e) => e.to_string(),
        };
        let huge = Offer {
            folder: Some("films".into()),
            ..offer("huge", "film", 1 << 60)
        };
        assert_eq!(why(&huge), NO_ROOM);
        assert!(transfers.incoming()?.is_empty() && everything(&inbox).is_empty());

        // It seemed to fit, but the disk was full in the middle.
        let film = Offer { size: 9, ..huge };
        assert_eq!(why(&film), "");
        transfers.bind_offer(&inbox, one, "huge", [7; 32])?;
        let entry = transfers.offer(one, "huge")?.ok_or("an offer")?;
        let part = entry.partial().ok_or("a part")?;
        std::fs::write(&part, "half")?;
        assert_eq!(transfers.offer(one, "huge")?.map(|r| r.missing()), Some(5));
        transfers.stopped(&inbox, one, "huge", false)?;
        assert!(part.exists(), "the next attempt goes on");
        transfers.stopped(&inbox, one, "huge", true)?;
        assert!(everything(&inbox).is_empty(), "others need the room");
        assert_eq!(why(&film), NO_ROOM, "not again and again");
        assert_eq!(why(&offer("other", "small", 9)), "");
        for since in transfers.state()?.full.values_mut() {
            *since -= PAUSE;
        }
        assert_eq!(why(&film), "");
        Ok(())
    }

    fn unpacked(
        transfers: &Transfers,
        inbox: &Path,
        files: &[(Offer, &str)],
    ) -> Result<Vec<String>> {
        let offers: Vec<_> = files.iter().map(|(offer, _)| offer.clone()).collect();
        let data: String = files.iter().map(|(_, text)| *text).collect();
        let peer = Id::from_bytes(ONE);
        let saved = transfers.unpack(inbox, peer, &offers, data.as_bytes(), 1 << 40)?;
        let name = |(path, new): (PathBuf, bool)| {
            let name = path.strip_prefix(inbox).expect("inside").to_string_lossy();
            format!(
                "{}{}",
                name.replace('\\', "/"),
                if new { "" } else { " again" }
            )
        };
        Ok(saved.into_iter().map(name).collect())
    }

    #[test]
    fn small_files_arrive_together_and_only_once() -> Result<()> {
        let (_folder, home, inbox) = inbox()?;
        let transfers = Transfers::open(&home)?;
        let file = |token: &str, name: &str, folder: Option<&str>, text: &'static str| {
            let folder = folder.map(str::to_owned);
            let offer = offer(token, name, text.len() as u64);
            (Offer { folder, ..offer }, text)
        };
        let mut files = [
            file("t1", "a", None, "one"),
            file("t2", "a", None, "two"),
            file("t3", "A", None, "three"),
            file("t4", "run", Some("x/y"), "four"),
            file("t5", "empty", Some("x"), ""),
        ];
        files[3].0.executable = true;
        let send = |files: &[(Offer, &str)]| unpacked(&transfers, &inbox, files);
        let names = ["a", "a (2)", "A (3)", "x/y/run", "x/empty"];
        assert_eq!(send(&files)?, names);
        let all = ["A (3)", "a", "a (2)", "x", "x/empty", "x/y", "x/y/run"];
        assert_eq!(everything(&inbox), all);
        for (name, (offer, text)) in names.iter().zip(&files) {
            let path = inbox.join(name);
            assert_eq!(std::fs::read_to_string(&path)?, *text);
            assert_eq!(version(&path)?, (offer.size, offer.modified));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = path.metadata()?.permissions().mode() & 0o777;
                assert_eq!(mode, if offer.executable { 0o700 } else { 0o600 });
            }
        }
        assert!(transfers.incoming()?.is_empty());

        // The answer got lost, so they come again, and somebody has used them.
        std::fs::write(inbox.join("a"), "edited")?;
        std::fs::remove_file(inbox.join("a (2)"))?;
        for transfers in [&transfers, &Transfers::open(&home)?] {
            let again = names.map(|name| format!("{name} again"));
            assert_eq!(unpacked(transfers, &inbox, &files)?, again);
        }
        assert_eq!(std::fs::read(inbox.join("a"))?, b"edited");
        assert_eq!(everything(&inbox).len(), all.len() - 1);
        // Another device cannot claim them by repeating a token.
        let two = Id::from_bytes(TWO);
        let saved = transfers.unpack(&inbox, two, &[files[0].0.clone()], b"one", 100)?;
        assert_eq!(saved, [(inbox.join("a (4)"), true)]);
        Ok(())
    }

    /// Something ends the program between any two steps.
    #[test]
    fn small_files_survive_a_crash_without_a_second_copy() -> Result<()> {
        let (_folder, home, inbox) = inbox()?;
        let files = [
            (offer("t1", "a", 3), "one"),
            (offer("t2", "b", 3), "two"),
            (offer("t3", "c", 5), "three"),
        ];
        let one = Id::from_bytes(ONE);
        let transfers = Transfers::open(&home)?;
        // The list has all three. One is in its place, one is a part, and somebody
        // has taken the name of the third one.
        for (offer, text) in &files {
            transfers.target(&inbox, one, offer, 1 << 40)?;
            let digest = sha2::Sha256::digest(text).into();
            transfers.bind_offer(&inbox, one, &offer.token, digest)?;
        }
        std::fs::write(inbox.join("a"), "one")?;
        let part = transfers
            .offer(one, "t2")?
            .and_then(|entry| entry.partial());
        std::fs::write(part.ok_or("a part")?, "t")?;
        std::fs::write(inbox.join("c"), "other")?;
        let transfers = Transfers::open(&home)?;
        assert_eq!(transfers.incoming()?.len(), 3);
        let saved = unpacked(&transfers, &inbox, &files)?;
        assert_eq!(saved, ["a again", "b", "c (2)"]);
        assert_eq!(everything(&inbox), ["a", "b", "c", "c (2)"]);
        assert_eq!(std::fs::read(inbox.join("c"))?, b"other");
        assert!(transfers.incoming()?.is_empty());

        // Every step of many messages can stay behind, and that counts for nothing.
        let left = |n: usize| {
            let offer = offer(&format!("left{n}"), &format!("left{n}"), 4);
            let taken = HashSet::new();
            let arrival =
                transfers
                    .state()?
                    .address(&inbox, &one.text(), (&offer, b"left"), &taken);
            Ok::<_, Failure>(arrival?.entry)
        };
        let many: Vec<_> = (0..MAX_RECEIVING).map(left).collect::<Result<_>>()?;
        for entry in &many[..9] {
            std::fs::write(entry.partial().ok_or("a part")?, "le")?;
        }
        std::fs::write(&many[9].path, "left")?;
        std::fs::write(&many[10].path, "mine")?;
        let changes = many.into_iter().map(Change::Receive);
        transfers.state()?.save(changes.collect(), Safe::InOrder)?;
        assert_eq!(
            unpacked(&transfers, &inbox, &[(offer("t6", "f", 1), "6")])?,
            ["f"]
        );
        transfers.target(&inbox, one, &offer("t7", "g", 1), 1 << 40)?;
        let transfers = Transfers::open(&home)?;
        transfers.tidy()?;
        assert_eq!(transfers.incoming()?.len(), 1);
        assert_eq!(
            everything(&inbox),
            ["a", "b", "c", "c (2)", "f", "left10", "left9"]
        );
        let again = unpacked(&transfers, &inbox, &[(offer("left9", "left9", 4), "left")])?;
        assert_eq!(again, ["left9 again"]);

        // The sender never comes back.
        transfers.target(&inbox, one, &offer("t4", "d", 4), 1 << 40)?;
        transfers.bind_offer(&inbox, one, "t4", [7; 32])?;
        std::fs::write(inbox.join("d"), "four")?;
        transfers.target(&inbox, one, &offer("t5", "e", 4), 1 << 40)?;
        transfers.tidy()?;
        let left = transfers.incoming()?;
        let left: Vec<_> = left.iter().map(|entry| &*entry.token).collect();
        assert_eq!(left, ["t7", "t5"]);
        assert_eq!(version(&inbox.join("d"))?, (4, 1_000_000_000_000));
        Ok(())
    }

    #[test]
    fn a_message_with_small_files_is_checked() -> Result<()> {
        let (_folder, home, inbox) = inbox()?;
        let transfers = Transfers::open(&home)?;
        let one = Id::from_bytes(ONE);
        let files = |sizes: &[u64]| -> Vec<Offer> {
            let sizes = sizes.iter().enumerate();
            sizes
                .map(|(n, size)| offer(&format!("t{n}"), "a", *size))
                .collect()
        };
        let save = |files: &[Offer], data: &[u8], most| {
            let saved = transfers.unpack(&inbox, one, files, data, most);
            saved.map(|saved| saved.len())
        };
        for (sizes, data) in [
            (&[][..], &b""[..]),
            (&[2, 2], b"abc"),
            (&[2, 2], b"abcde"),
            (&[u64::MAX, 2], b"abcd"),
        ] {
            assert!(save(&files(sizes), data, 1 << 40).is_err(), "{sizes:?}");
        }
        assert!(save(&files(&[2, 2]), b"abcd", 3).is_err(), "too many bytes");
        assert!(everything(&inbox).is_empty() && transfers.incoming()?.is_empty());

        // One with a problem stops only those after it, and tells why when it is
        // the first.
        std::fs::write(inbox.join("file"), "x")?;
        let mut some = files(&[1, 1, 1]);
        some[1].folder = Some("file/sub".into());
        assert_eq!(save(&some, b"abc", 1 << 40)?, 1);
        let e = save(&some[1..], b"bc", 1 << 40).err().ok_or("blocked")?;
        assert!(e.to_string().contains("blocks"), "{e}");
        assert_eq!(save(&some[2..], b"c", 1 << 40)?, 1);
        // Two of them with the same name but for a folder that cannot be made.
        transfers.target(&inbox, one, &offer("t9", "d", 4), 1 << 40)?;
        let id = transfers.offer(one, "t9")?.ok_or("an offer")?.id();
        transfers.discard(&id)?;
        let e = save(&[offer("t9", "d", 4)], b"four", 1 << 40).err();
        assert!(e.is_some_and(|e| e.to_string().contains("discarded")));

        let good = offer(&"0f".repeat(16), "a", 1);
        good.check(1)?;
        let long = vec!["n".repeat(100); 7].join("/");
        for (name, token, folder) in [
            ("a/b", &*good.token, None),
            ("a", "0f", None),
            ("a", &*"0g".repeat(16), None),
            ("a", &*good.token, Some("../up".to_owned())),
            ("a", &*good.token, Some(["d"; MAX_DEPTH + 1].join("/"))),
            (&*"n".repeat(100), &*good.token, Some(long.clone())),
        ] {
            let bad = Offer {
                folder,
                ..offer(token, name, 1)
            };
            assert!(bad.check(1).is_err(), "{bad:?}");
        }
        let fits = Offer {
            folder: Some(["d"; MAX_DEPTH].join("/")),
            ..good.clone()
        };
        fits.check(1)?;
        assert!(
            Offer {
                folder: Some(long),
                ..good
            }
            .check(1)
            .is_ok()
        );
        Ok(())
    }

    /// Each sender may still ask about its own files, however many another one sends.
    #[test]
    fn one_device_cannot_make_this_one_forget_the_files_of_others() -> Result<()> {
        let (_folder, home, inbox) = inbox()?;
        let transfers = Transfers::open(&home)?;
        let list = |peer: [u8; 8], count: usize, start: &str| -> Result<()> {
            let state = &mut *transfers.state()?;
            for n in 0..count {
                let offer = offer(&format!("{start}{n}"), &format!("{start}{n}"), 1);
                let peer = Id::from_bytes(peer).text();
                let entry = Receiving::new(&peer, &offer, inbox.join(&offer.name));
                state.list.apply(Change::Receive(Receiving {
                    finished: Some(now()),
                    ..entry
                }));
            }
            Ok(())
        };
        list(ONE, 300, "a")?;
        list(TWO, MAX_RECEIVED, "b")?;
        transfers.target(
            &inbox,
            Id::from_bytes(TWO),
            &offer("new", "new", 1),
            1 << 40,
        )?;
        let known = |peer: [u8; 8], token: &str| -> Result<bool> {
            let peer = Id::from_bytes(peer).text();
            Ok(transfers.state()?.list.incoming.get(&peer, token).is_some())
        };
        assert!(known(ONE, "a0")? && known(ONE, "a299")?);
        assert!(!known(TWO, "b0")? && !known(TWO, "b299")? && known(TWO, "b300")?);
        assert_eq!(transfers.state()?.list.incoming.all.len(), MAX_RECEIVED + 1);
        assert!(Transfers::open(&home)?.state()?.list.incoming.places.len() == MAX_RECEIVED + 1);
        Ok(())
    }

    /// Space that senders reserve comes back without anyone's help, and one
    /// device cannot take all of it.
    #[test]
    fn abandoned_offers_expire_and_one_device_leaves_room() -> Result<()> {
        let (_folder, home, inbox) = inbox()?;
        let (one, two) = (Id::from_bytes(ONE), Id::from_bytes(TWO));
        let transfers = Transfers::open(&home)?;
        let take = |peer, token, size| {
            let place = transfers.target(&inbox, peer, &offer(token, "a", size), 100);
            place.map(drop)
        };
        // A single file may be large. More of them have to share.
        take(one, "big", 80)?;
        assert!(take(one, "more", 1).is_err());
        assert!(take(two, "other", 21).is_err());
        take(two, "other", 20)?;
        let digest = [7; 32];
        transfers.bind_offer(&inbox, one, "big", digest)?;
        let entry = transfers.offer(one, "big")?.ok_or(Error::State)?;
        let partial = TransferControl::partial_path(one, &entry.path, &digest)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o755);
        options.open(&partial)?;
        let age = |days: u64| -> Result<()> {
            for r in transfers.state()?.list.incoming.all.values_mut() {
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
        let (_folder, home, first) = inbox()?;
        let second = first.with_file_name("y");
        std::fs::create_dir(&second)?;
        let peer = Id::from_bytes(ONE);
        let transfers = Transfers::open(&home)?;
        let target = |inbox: &Path| -> Result<PathBuf> {
            let place = transfers.target(inbox, peer, &offer("t", "a", 4), 100)?;
            Ok(place.0)
        };
        let path = target(&first)?;
        assert!(target(&second).is_err());
        let missing = |size| transfers.target(&first, peer, &offer("t", "a", size), 100);
        assert!(missing(4)?.1.is_some());
        std::fs::write(&path, "done")?;
        transfers.received(peer, "t")?;
        assert_eq!(version(&path)?, (4, 1_000_000_000_000));
        // Somebody changes it here. That is none of the sender's business.
        std::fs::write(&path, "mine")?;
        let changed = version(&path)?;
        assert_eq!(target(&second)?, path);
        assert!(missing(4)?.1.is_none(), "it needs no room any more");
        transfers.received(peer, "t")?;
        assert_eq!(version(&path)?, changed);
        std::fs::remove_file(&path)?;
        assert!(target(&second).is_err());
        assert_eq!(target(&first)?, path);
        assert_eq!(transfers.incoming()?.len(), 1, "it comes again");
        Ok(())
    }

    #[test]
    fn offers_keep_their_place_across_restarts_and_never_overwrite() -> Result<()> {
        let (_folder, home, inbox) = inbox()?;
        std::fs::write(inbox.join("a.txt"), "kept")?;
        let (one, two) = (Id::from_bytes(ONE), Id::from_bytes(TWO));
        let take = |transfers: &Transfers, peer, token: &str, name: &str, size, most| {
            let place = transfers.target(&inbox, peer, &offer(token, name, size), most);
            place.map(|(path, _)| path)
        };
        let first = take(&Transfers::open(&home)?, one, "t1", "a.txt", 5, 20)?;
        assert_eq!(first, inbox.join("a (2).txt"));
        let transfers = Transfers::open(&home)?;
        let take = |peer, token, name, size, most| take(&transfers, peer, token, name, size, most);
        assert_eq!(take(one, "t1", "a.txt", 5, 20)?, first);
        assert!(take(one, "t1", "a.txt", 6, 20).is_err());
        assert!(take(one, "over", "b", 16, 20).is_err());
        assert_eq!(take(one, "t1", "a.txt", 5, 5)?, first);
        // A name that differs only in case is the same one on many disks.
        let next = take(one, "t2", "A.txt", 5, 20)?;
        let exact = !inbox.join("A.TXT").exists();
        let free = if exact { "A.txt" } else { "A (3).txt" };
        assert_eq!(next, inbox.join(free));
        // Another device cannot claim an offer by repeating its token.
        assert_ne!(take(two, "t1", "a.txt", 5, 20)?, first);
        transfers.received(one, "t1")?;
        assert_eq!(transfers.incoming()?.len(), 2);
        // One device cannot take all places.
        let fill = |peer: Id, count: usize| -> Result<()> {
            let list = &mut transfers.state()?.list;
            for n in 0..count {
                let offer = offer(&format!("fill{n}"), &format!("fill{n}"), 1);
                let path = inbox.join(peer.text()).join(&offer.name);
                let entry = Receiving::new(&peer.text(), &offer, path);
                list.apply(Change::Receive(entry));
            }
            Ok(())
        };
        let three = Id::from_bytes([3; 8]);
        fill(three, MAX_RECEIVING / 2)?;
        let take = |peer, token| take(peer, token, "c", 1, u64::MAX);
        assert!(take(three, "more").is_err());
        take(one, "newer")?;
        let left = MAX_RECEIVING - transfers.incoming()?.len();
        fill(Id::from_bytes([4; 8]), left)?;
        assert!(take(one, "newest").is_err());
        Ok(())
    }
}

//! Finds out what changed in the folder on this device.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use super::commit::went_away;
use super::disk::{self, DiskStamp, Found, Listing, Safe};
use super::entry::{Clock, Device, Sha, SyncEntry};
use super::find::{Finder, Spot};
use super::index::{Index, Record, Update};
use super::notices::{Notices, Pending};
use super::plan::is_second;
use super::rights::{Agreed, Rights};
use super::store::Seen;
use super::{Folder, LeftOut, blocking, names};
use crate::Result;

/// The shortest time between two looks at the folder.
const TICK: Duration = Duration::from_millis(500);
/// The longest time until a change inside a file is noticed.
const LONGEST: Duration = Duration::from_secs(30);
/// The longest pause after a scan, however long that took.
const PAUSE: Duration = Duration::from_secs(2);
/// How long the folder counts as being worked on after a change.
const BUSY: Duration = Duration::from_secs(30);
/// Coalesces the events emitted together for a single write.
const NOTICE_BATCH: Duration = Duration::from_millis(25);
/// Larger files are read on the side, so that others do not wait for them.
const LARGE: u64 = if cfg!(test) { 1 << 20 } else { 256 << 20 };
/// How long such a file has to be left alone first. Reading one that a program
/// keeps writing would never end.
const LARGE_QUIET_MS: u64 = 10_000;
/// How much is read before the others may hear of it.
const BATCH: Duration = Duration::from_secs(1);
const BATCH_FILES: usize = 2048;

/// Why files are left out that the list has no room for.
const FULL: &str = "the folder is full";

/// A large file that is being read.
pub struct Reading {
    found: Found,
    job: JoinHandle<Result<Option<(Sha, bool)>>>,
}

/// What a listing shows to be different from the index.
#[derive(Debug, Default)]
struct Differences {
    read: Vec<Found>,
    /// Files that are not there any more, their sizes and contents.
    missing: Vec<(Arc<str>, u64, Sha)>,
    /// Large files that nobody has read yet, and how large they are. A missing
    /// file may be among them under a new name.
    unread: Vec<(Box<str>, u64)>,
    /// There are more files than the list can take.
    full: bool,
    left_out: Option<(usize, String)>,
    /// Something changed during the scan. The next one has to look again.
    raced: bool,
}

/// Collects the differences.
struct Comparison<'a> {
    out: Differences,
    before: u64,
    now_ms: u64,
    /// Paths that must be hashed even if their metadata stamp matches.
    recheck: &'a HashSet<String>,
    /// Files with new names.
    added: Vec<Found>,
}

impl Comparison<'_> {
    fn read(&mut self, found: Found, new: bool) {
        // A file that some program keeps writing is not one that was moved.
        if found.stamp.size >= LARGE && (new || is_quiet(&found, self.now_ms)) {
            let large = (found.path.clone(), found.stamp.size);
            self.out.unread.push(large);
        }
        self.out.read.push(found);
    }
    fn known(&mut self, found: Found, record: &Record) {
        if record.revision > self.before {
            self.out.raced = true;
        } else if record.disk != Some(found.stamp)
            || record.fresh
            || self.recheck.contains(&*found.path)
        {
            self.read(found, false);
        }
    }
    /// Takes the new files, or as many as the list has room for. Names that end
    /// make room first. One of the new files may be one of those under its new
    /// name, which only reading can tell. If it was left out, others would delete
    /// the old one. So whatever has the size of a missing file is read.
    fn admit(&mut self, room: usize) {
        let room = room + self.out.missing.len();
        self.out.full = self.added.len() > room;
        let sizes: HashSet<u64> = match self.out.full {
            true => self.out.missing.iter().map(|(_, size, _)| *size).collect(),
            false => HashSet::new(),
        };
        let may_be_old = |found: &Found| sizes.contains(&found.stamp.size);
        let old = self.added.iter().filter(|found| may_be_old(found)).count();
        let mut room = room.saturating_sub(old);
        for found in std::mem::take(&mut self.added) {
            if self.out.full && !may_be_old(&found) {
                if room == 0 {
                    let example = || (0, found.path.into());
                    self.out.left_out.get_or_insert_with(example).0 += 1;
                    continue;
                }
                room -= 1;
            }
            self.read(found, true);
        }
    }
    fn missing(&mut self, path: &Arc<str>, record: &Record) {
        if record.revision > self.before {
            self.out.raced = true;
        } else {
            let (size, content) = (record.entry.size, record.entry.sha256);
            self.out.missing.push((path.clone(), size, content));
        }
    }
}

/// Whether no program is writing a large file at the moment.
fn is_quiet(found: &Found, now_ms: u64) -> bool {
    now_ms.abs_diff(found.stamp.mtime_ms()) > LARGE_QUIET_MS
}

/// `before` is the revision from before the listing. Files that another device
/// sent since then may be absent from it. `same_file` tells whether two names
/// lead to one file on this disk.
fn compare(
    index: &Index,
    listing: &mut Listing,
    before: u64,
    recheck: &HashSet<String>,
    same_file: impl Fn(&str, &str) -> bool,
) -> Differences {
    let mut all = Comparison {
        out: Differences::default(),
        before,
        now_ms: disk::now_ms(),
        recheck,
        added: Vec::new(),
    };
    // Apple's file systems may return another form of a name than they got. The
    // list has the usual one, except for names that came in another form.
    let (mut other_forms, mut turned) = (Vec::new(), false);
    for found in &mut listing.files {
        if let Some(usual) = &mut found.usual
            && !index.is_live(&found.path)
        {
            std::mem::swap(&mut found.path, usual);
            turned = true;
        }
    }
    if turned {
        // The exact name comes first where both exist.
        let place = |a: &Found, b: &Found| {
            let exact = a.usual.is_some().cmp(&b.usual.is_some());
            a.path.cmp(&b.path).then(exact)
        };
        listing.files.sort_by(place);
    }
    let mut known = index.iter().peekable();
    // Both are sorted by path.
    for mut found in std::mem::take(&mut listing.files) {
        while let Some((path, record)) = known.next_if(|(path, _)| ***path < *found.path) {
            if !record.entry.deleted {
                all.missing(path, record);
            }
        }
        let record = known.next_if(|(path, _)| ***path == *found.path);
        match record.map(|(_, record)| record) {
            Some(record) if record.revision > before || !record.entry.deleted => {
                all.known(found, record);
            }
            _ if cfg!(target_vendor = "apple") && !found.path.is_ascii() => {
                // On some drives these are two files. Then each keeps its name.
                if let Some(raw) = found.usual.take()
                    && !same_file(&found.path, &raw)
                {
                    found.path = raw;
                }
                other_forms.push(found);
            }
            _ => all.added.push(found),
        }
    }
    for (path, record) in known.filter(|(_, record)| !record.entry.deleted) {
        all.missing(path, record);
    }
    let mut still_here = HashSet::new();
    for mut found in other_forms {
        let other = index.other_form(&found.path);
        if let Some((other, record)) =
            other.and_then(|name| Some((name.clone(), index.get(&name)?)))
        {
            // If both names are in the listing, this disk keeps them apart.
            let name = |(path, ..): &(Arc<str>, u64, Sha)| (**path).cmp(&*other);
            let missing = all.out.missing.binary_search_by(name).is_ok();
            if record.revision > before || missing && still_here.insert(other.clone()) {
                found.path = (*other).into();
                all.known(found, record);
                continue;
            }
        }
        all.added.push(found);
    }

    if listing.partial {
        all.out.missing.clear();
    }
    let skipped = &listing.skipped;
    let is_skipped = |path: &str| {
        let folders = path.match_indices('/').filter_map(|(at, _)| path.get(..at));
        skipped.contains(path) || folders.into_iter().any(|folder| skipped.contains(folder))
    };
    let missing = &mut all.out.missing;
    missing.retain(|(path, ..)| !still_here.contains(path) && !is_skipped(path));
    all.admit(index.room().files);
    all.out
}

/// A file that was read.
struct Read {
    found: Found,
    sha: Sha,
    fresh: bool,
    /// Names that end with it, because it has taken their place.
    before: Vec<Arc<str>>,
}

impl Read {
    fn new(found: Found, (sha, fresh): (Sha, bool)) -> Self {
        Self {
            found,
            sha,
            fresh,
            before: Vec::new(),
        }
    }
}

/// Files that are not there any more. Each of them ends together with the file
/// that took its place. Otherwise others would delete one that only moved, or
/// take two names that differ in case for a conflict.
#[derive(Default)]
struct Missing {
    /// Those that nothing has replaced yet, and their sizes.
    left: BTreeMap<Arc<str>, u64>,
    names: HashMap<String, Vec<Arc<str>>>,
    contents: HashMap<Sha, Vec<Arc<str>>>,
    /// Sizes of files that could not be read. A missing file of such a size may
    /// be one of them.
    doubtful: HashSet<u64>,
}

impl Missing {
    fn add(&mut self, path: Arc<str>, size: u64, content: Sha) {
        let names = self.names.entry(names::folded(&path)).or_default();
        names.push(path.clone());
        self.contents.entry(content).or_default().push(path.clone());
        self.left.insert(path, size);
    }
    /// What a file replaces that was found with this name and content.
    fn follow(&mut self, path: &str, content: &Sha) -> Vec<Arc<str>> {
        if self.left.is_empty() {
            return Vec::new();
        }
        let mut old = self.names.remove(&names::folded(path)).unwrap_or_default();
        old.retain(|path| self.left.remove(path).is_some());
        while old.is_empty()
            && let Some(path) = self.contents.get_mut(content).and_then(Vec::pop)
        {
            old.extend(self.left.remove_entry(&path).map(|(path, _)| path));
        }
        old
    }
    /// Those that are really gone, as far as anybody can tell.
    fn gone(&mut self) -> Vec<Arc<str>> {
        let left = std::mem::take(&mut self.left).into_iter();
        let sure = left.filter(|(_, size)| !self.doubtful.contains(size));
        sure.map(|(path, _)| path).collect()
    }
}

/// What is left to do in one scan.
struct Work {
    waiting: std::vec::IntoIter<Found>,
    missing: Missing,
    /// New files that have to wait until all missing ones have made room.
    late: Vec<Read>,
    /// See [`Differences::full`].
    full: bool,
    /// The revision from before the listing.
    before: u64,
}

/// The rights of a file that was read here. `before` is the name that it had, if
/// it has moved.
fn rights_here(record: Option<&Record>, before: Option<&SyncEntry>, now: Option<Rights>) -> Agreed {
    let known = record.map_or_else(Agreed::default, |record| record.entry.rights);
    match record.filter(|record| !record.entry.deleted) {
        Some(record) => known.seen(record.disk.and_then(|disk| disk.rights), now),
        // A new file. If the disk keeps no rights, a file that moved still has
        // those that others know.
        None => match now.or(before.map(|entry| entry.rights.rights())) {
            Some(now) => known.changed(now),
            None => known,
        },
    }
}

/// The new state of a file that was read here.
fn read_here(index: &Index, own: Device, read: &Read) -> SyncEntry {
    let (path, stamp, sha) = (&*read.found.path, read.found.stamp, read.sha);
    let record = index.get(path);
    let before = read.before.first().and_then(|name| index.get(name));
    let rights = rights_here(record, before.map(|old| &old.entry), stamp.rights);
    let version = match record.map(|record| &record.entry) {
        // Only its time or its rights changed.
        Some(entry) if !entry.deleted && entry.sha256 == sha => {
            return SyncEntry {
                rights,
                ..entry.clone()
            };
        }
        Some(entry) => entry.version.bumped(index.writer()),
        None => Clock::first(index.writer()),
    };
    // A file with another name is still from whoever wrote it. Several devices can
    // move it at once, and a second file must get the same name from all of them.
    let moved = before.filter(|old| old.entry.sha256 == sha);
    SyncEntry {
        rights,
        sha256: sha,
        size: stamp.size,
        mtime_ms: stamp.mtime_ms(),
        deleted: false,
        version,
        origin: moved.map_or(own, |old| old.entry.origin),
    }
}

impl Folder {
    /// Compares the folder with the list and saves what changed here. Returns
    /// whether something did, or may have.
    #[cfg(test)]
    pub async fn refresh(self: &Arc<Self>) -> Result<bool> {
        Ok(self.scan().await?.0)
    }

    /// Like `refresh`. Also returns how long it took to look at every file,
    /// without reading and saving the changed ones.
    async fn scan(self: &Arc<Self>) -> Result<(bool, Duration)> {
        let folder = self.clone();
        let looked = blocking(move || {
            let started = Instant::now();
            Ok((folder.look()?, started.elapsed()))
        });
        let ((mut differences, before), cost) = looked.await?;
        differences.read.sort_by_key(|found| found.stamp.size);
        let small = differences
            .read
            .partition_point(|found| found.stamp.size < LARGE);
        let large = differences.read.split_off(small);
        let mut changed = differences.raced;

        let mut done: Vec<_> = self.read_large(large).await.into_iter().collect();
        let mut unread: HashSet<u64> = HashSet::new();
        for (path, size) in differences.unread {
            if done.iter().all(|read: &Read| read.found.path != path) {
                unread.insert(size);
            }
        }
        let mut missing = Missing::default();
        for (path, size, content) in differences.missing {
            // This may be the old name of one that is still to be read.
            if unread.contains(&size) {
                changed = true;
            } else {
                missing.add(path, size, content);
            }
        }
        let mut work = Work {
            waiting: differences.read.into_iter(),
            missing,
            late: Vec::new(),
            full: differences.full,
            before,
        };
        loop {
            let folder = self.clone();
            let step = blocking(move || {
                let saved = folder.step(&mut work, done)?;
                Ok((work, saved))
            });
            let (left, saved) = step.await?;
            changed |= saved;
            if left.waiting.len() == 0 {
                return Ok((changed, cost));
            }
            (work, done) = (left, Vec::new());
        }
    }

    /// Reads some more files and saves what they are, together with the names
    /// that they replace. Returns whether anything changed.
    fn step(&self, work: &mut Work, mut done: Vec<Read>) -> Result<bool> {
        let (started, mut finder) = (Instant::now(), self.finder());
        while done.len() < BATCH_FILES && started.elapsed() < BATCH {
            let Some(found) = work.waiting.next() else {
                break;
            };
            let read = disk::read_found(&mut finder, &found);
            match self.readable(&found, read) {
                Some(read) => done.push(Read::new(found, read)),
                // The next scan may leave it out, and then nobody would know.
                None if work.full => drop(work.missing.doubtful.insert(found.stamp.size)),
                None => {}
            }
        }
        for read in &mut done {
            read.before = work.missing.follow(&read.found.path, &read.sha);
        }
        let (last, mut gone) = (work.waiting.len() == 0, Vec::new());
        if last {
            gone = work.missing.gone();
            done.append(&mut work.late);
        }
        let (saved, mut late) = self.save_scan(done, gone, work.before)?;
        if !last {
            work.late.append(&mut late);
        } else if let Some(read) = late.first() {
            self.say_left_out(FULL, late.len(), &read.found.path);
        }
        Ok(saved)
    }

    fn look(&self) -> Result<(Differences, u64)> {
        self.ensure_not_home()?;
        let recheck = self.take_recheck();
        let before = self.state.blocking_lock().index.revision();
        let mut own = self.homes.inside(&self.root);
        let mut listing = disk::list(&self.root, &own, self.usual.is_some())?;
        let drive = disk::drive(&self.root.symlink_metadata()?);
        self.drive.store(drive, Ordering::Relaxed);
        listing.homes.iter().for_each(|home| own.add(home));
        if let Ok(mut private) = self.private.lock() {
            *private = Arc::new(own);
        }
        let mut left_out = std::mem::take(&mut listing.left_out);
        let files = listing.files.len();
        let mut second = listing.files.iter().filter(|found| is_second(&found.path));
        let conflict = second.next().map(|found| disk::shown(&found.path));
        let conflicts = usize::from(conflict.is_some()) + second.count();
        let place = |path: &str| {
            let meta = self.root.join(path).symlink_metadata().ok();
            meta.and_then(|meta| disk::place(&meta))
        };
        let differences = {
            let mut state = self.state.blocking_lock();
            // Afterwards, because a drive can go away in between.
            state.store.check()?;
            state.leave(&listing.away)?;
            compare(
                &state.index,
                &mut listing,
                before,
                &recheck,
                |one, other| place(one) == place(other),
            )
        };
        if differences.raced && !recheck.is_empty() {
            self.requeue_recheck(recheck);
        }
        if let Ok(mut folders) = self.folders.lock() {
            *folders = listing.folders;
        }
        left_out.extend(differences.left_out.clone().map(|out| (FULL, out)));
        for (why, (count, path)) in &left_out {
            self.say_left_out(why, *count, path);
        }
        self.report(|report| {
            (report.files, report.conflicts, report.conflict) = (files, conflicts, conflict);
            let left_out = left_out.into_iter().map(|(why, (count, path))| LeftOut {
                why: why.into(),
                count,
                example: disk::shown(&path),
            });
            report.left_out = left_out.collect();
        });
        // Everybody has some, and their number changes all the time.
        if let Some((count, path)) = listing.hidden.filter(|_| !*self.scanned.borrow()) {
            self.say_left_out("hidden files and folders never are", count, &path);
        }
        Ok((differences, before))
    }

    /// Re-reads paths already in the index. A notification only supplies a
    /// name. The same path checks and content verification as a scan apply.
    pub(super) fn look_changed(&self, paths: HashSet<String>) -> Result<()> {
        self.ensure_not_home()?;
        let (before, paths) = {
            let state = self.state.blocking_lock();
            state.store.check()?;
            let index = &state.index;
            let named = paths.into_iter().filter_map(|path| {
                if index.is_live(&path) {
                    Some(path)
                } else {
                    index.other_form(&path).map(|name| name.to_string())
                }
            });
            (index.revision(), named.collect::<HashSet<_>>())
        };
        if paths.is_empty() {
            return Ok(());
        }
        let own = Arc::new(self.homes.inside(&self.root));
        let drive = self.drive.load(Ordering::Relaxed);
        let mut finder = Finder::new(&self.root, own).on_drive(drive);
        let mut read = Vec::new();
        for path in paths {
            let Ok(Spot::File(file, meta)) = finder.look(&path) else {
                continue;
            };
            // The full scan handles large files once they have gone quiet.
            if meta.len() >= LARGE {
                continue;
            }
            let mut stamp = DiskStamp::of_path(&file, &meta);
            stamp.rights = stamp.rights.filter(|_| self.usual.is_some());
            let found = Found {
                path: path.into(),
                stamp,
                usual: None,
            };
            let result = disk::read_found(&mut finder, &found);
            if let Some(data) = self.readable(&found, result) {
                read.push(Read::new(found, data));
            }
        }
        self.save_scan(read, Vec::new(), before)?;
        Ok(())
    }

    fn say_left_out(&self, why: &str, count: usize, example: &str) {
        let more = match count {
            1 => String::new(),
            _ => format!(" and {} more", count - 1),
        };
        let example = disk::shown(example);
        self.warn_once(format!("Not synced: {example}{more} ({why})."));
    }

    /// Says so if a file cannot be read at all.
    fn readable(&self, found: &Found, read: Result<Option<(Sha, bool)>>) -> Option<(Sha, bool)> {
        read.unwrap_or_else(|e| {
            // One that is gone by now is none that cannot be read.
            if !went_away(&e) {
                self.warn_once(format!("Could not read {}: {e}", disk::shown(&found.path)));
            }
            None
        })
    }

    /// Reads one large file at a time. Returns it once it was read.
    async fn read_large(&self, mut large: Vec<Found>) -> Option<Read> {
        let now = disk::now_ms();
        large.retain(|found| is_quiet(found, now));
        let mut reading = self.reading.lock().await;
        let mut done = None;
        if let Some(Reading { found, job }) = reading.take_if(|r| r.job.is_finished()) {
            let read = job.await.unwrap_or(Ok(None));
            let read = self.readable(&found, read);
            done = read.map(|read| Read::new(found, read));
        }
        if let Some(read) = &done {
            large.retain(|other| other.path != read.found.path);
        }
        if reading.is_none() && !large.is_empty() {
            let (found, root, own) = (large.remove(0), self.root.clone(), self.private());
            let file = found.clone();
            let job = tokio::task::spawn_blocking(move || {
                disk::read_found(&mut Finder::new(&root, own), &file)
            });
            *reading = Some(Reading { found, job });
        }
        done
    }

    /// Whether a large file was read since the last scan.
    async fn large_is_read(&self) -> bool {
        let reading = self.reading.lock().await;
        reading.as_ref().is_some_and(|r| r.job.is_finished())
    }

    /// Saves what was read, and the end of the files that are gone. Returns
    /// whether anything changed, or may have, and the new files for which there
    /// was no room.
    fn save_scan(
        &self,
        mut read: Vec<Read>,
        mut gone: Vec<Arc<str>>,
        before: u64,
    ) -> Result<(bool, Vec<Read>)> {
        // A program can delete a file and write it again right away.
        let mut finder = self.finder();
        let mut absent = |path: &Arc<str>| finder.look(path).is_ok_and(|spot| spot.is_absent());
        gone.retain(&mut absent);
        for read in &mut read {
            read.before.retain(&mut absent);
        }
        if read.is_empty() && gone.is_empty() {
            return Ok((false, read));
        }
        let mut state = self.state.blocking_lock();
        // Another device can have changed a file since the listing.
        let mut skipped = false;
        let mut known = |index: &Index, path: &str| {
            let old = |record: &Record| record.revision <= before;
            let saving = self
                .saving
                .lock()
                .is_ok_and(|names| names.contains_key(path));
            let known = !saving && index.get(path).is_none_or(old);
            skipped |= !known;
            known
        };
        let (index, now) = (&state.index, disk::now_ms());
        let end = |path: &Arc<str>, known: &mut dyn FnMut(&Index, &str) -> bool| {
            let record = index.get(path).filter(|r| !r.entry.deleted)?;
            known(index, path).then(|| Update {
                path: path.to_string(),
                entry: record.entry.removed(self.own, index.writer(), now),
                disk: None,
                fresh: false,
                from: None,
            })
        };
        let mut updates = Vec::with_capacity(read.len() + gone.len());
        updates.extend(gone.iter().filter_map(|path| end(path, &mut known)));
        let (mut room, mut late) = (index.room().files + updates.len(), Vec::new());
        // Those that have moved bring their own room.
        read.sort_by_key(|read| read.before.is_empty());
        let mut requeue = Vec::new();
        for read in read {
            if !known(index, &read.found.path) {
                requeue.push(read.found.path.into());
                continue;
            }
            let ends = updates.len();
            updates.extend(read.before.iter().filter_map(|path| end(path, &mut known)));
            room += updates.len() - ends;
            if !index.is_live(&read.found.path) {
                if room == 0 {
                    late.push(read);
                    continue;
                }
                room -= 1;
            }
            updates.push(Update {
                entry: read_here(index, self.own, &read),
                path: read.found.path.into(),
                disk: Some(read.found.stamp),
                fresh: read.fresh,
                from: None,
            });
        }
        if !requeue.is_empty() {
            self.requeue_recheck(requeue);
        }
        let any = skipped || !updates.is_empty();
        // Another device must never hear a number that a power cut takes back.
        // The next change would then get the same one.
        self.save(&mut state, updates, Safe::ForGood)?;
        Ok((any, late))
    }

    /// Keeps the list up to date for as long as it describes this folder. Ends
    /// when another list has taken its place. A look at every file takes time in
    /// a large folder, so a quiet one gets it less often. New and removed files
    /// show in the folders at once.
    pub async fn watch(self: Arc<Self>) -> Result<()> {
        let notices = Arc::new(Notices::default());
        let _watcher = {
            let (folder, notices) = (self.clone(), notices.clone());
            blocking(move || Ok(notices.watch(&folder.root))).await?
        };
        self.watch_with(notices, true).await
    }

    async fn watch_with(self: Arc<Self>, notices: Arc<Notices>, _direct: bool) -> Result<()> {
        #[cfg(target_os = "macos")]
        let mut vnodes = if _direct {
            super::vnodes::Vnodes::new(&self)
        } else {
            super::vnodes::Vnodes::default()
        };
        #[cfg(target_os = "macos")]
        let mut stats = tokio::task::JoinSet::new();
        let mut busy_until = Instant::now();
        loop {
            let mut cost = TICK;
            match self.scan().await {
                Ok((changed, took)) => {
                    cost = took;
                    self.scanned.send_replace(true);
                    if changed {
                        busy_until = Instant::now() + BUSY;
                    }
                    #[cfg(target_os = "macos")]
                    {
                        vnodes.refresh(&self).await;
                        if _direct
                            && vnodes.uncovered()
                            && self.state.lock().await.index.live() > super::vnodes::DEFAULT_FILES
                        {
                            // Keep a completed attempt in the set on unsupported volumes.
                            if stats.is_empty() {
                                stats.spawn(super::apfs::watch(self.clone()));
                            }
                        } else if !stats.is_empty() {
                            stats.shutdown().await;
                        }
                    }
                }
                Err(_) if self.state.lock().await.store.seen() == Seen::Other => {
                    return Ok(());
                }
                Err(_) if self.ensure_not_home().is_err() => {
                    return Ok(());
                }
                Err(e) => {
                    #[cfg(target_os = "macos")]
                    vnodes.clear();
                    self.warn_once(format!("Could not read the folder: {e}"));
                }
            }
            let now = Instant::now();
            let share = if now < busy_until { 10 } else { 50 };
            let next = now + (cost * share).clamp(TICK, LONGEST);
            let first_check = now + (cost * 4).clamp(TICK, PAUSE);
            let mut check = first_check;
            let wake = self.scan_wake.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            loop {
                if self.ensure_not_home().is_err() {
                    return Ok(());
                }
                if Instant::now() >= next || self.has_recheck() || self.large_is_read().await {
                    break;
                }
                let local = async {
                    #[cfg(target_os = "macos")]
                    return vnodes.receive(&self).await;
                    #[cfg(not(target_os = "macos"))]
                    std::future::pending::<Pending>().await
                };
                tokio::select! {
                    () = &mut wake => break,
                    pending = async {
                        tokio::select! {
                            direct = local => Some(direct),
                            () = notices.ready.notified() => None,
                        }
                    } => {
                        tokio::time::sleep(NOTICE_BATCH).await;
                        match pending.unwrap_or_else(|| notices.take()) {
                            Pending::Rescan => {
                                tokio::time::sleep_until(first_check.min(next).into()).await;
                                break;
                            }
                            Pending::Paths(paths) if !paths.is_empty() => {
                                let folder = self.clone();
                                if blocking(move || folder.look_changed(paths)).await.is_err() {
                                    break;
                                }
                            }
                            Pending::Paths(_) => {}
                        }
                        if Instant::now() < check {
                            continue;
                        }
                    }
                    () = tokio::time::sleep_until(check.min(next).into()) => {}
                }
                if Instant::now() >= next {
                    break;
                }
                let folder = self.clone();
                let looked = blocking(move || {
                    let started = Instant::now();
                    if folder.ensure_not_home().is_err() {
                        return Ok((true, started.elapsed()));
                    }
                    let changed = folder.folders.lock().is_ok_and(|folders| folders.changed());
                    Ok((changed, started.elapsed()))
                });
                let (changed, cost) = looked.await?;
                if changed {
                    break;
                }
                check = Instant::now() + (cost * 50).clamp(TICK, PAUSE);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::entry::tests::{A, B, clock, device, live};
    use super::super::find::init_sync_root;
    use super::super::index::tests::{index, set_most, update};
    use super::super::own::Homes;
    use super::super::store::STATE_FILE;
    use super::super::tests::{entry, folder, folder_with, put};
    use super::*;
    use crate::Failure;

    #[tokio::test]
    async fn a_notice_only_rechecks_its_path_even_when_the_disk_stamp_matches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let path = folder.root.join("edit");
        let other = folder.root.join("other");
        fs::write(&path, b"old")?;
        fs::write(&other, b"old")?;
        folder.refresh().await?;

        fs::write(&path, b"new")?;
        fs::write(&other, b"new")?;
        let entry_before = entry(&folder, "edit").await.ok_or("missing")?;
        let meta = path.symlink_metadata()?;
        let mut stamp = DiskStamp::of_path(&path, &meta);
        stamp.rights = stamp.rights.filter(|_| folder.usual.is_some());
        // Exercise a coarse filesystem clock by making the existing stamp
        // match the new file while keeping the old hash in the index.
        folder.state.lock().await.index.put(Update {
            path: "edit".into(),
            entry: entry_before,
            disk: Some(stamp),
            fresh: false,
            from: None,
        });

        let watcher = folder.clone();
        blocking(move || watcher.look_changed(["edit".into()].into())).await?;
        assert_eq!(
            entry(&folder, "edit").await.map(|entry| entry.sha256),
            Some(Sha::of(b"new"))
        );
        assert_eq!(
            entry(&folder, "other").await.map(|entry| entry.sha256),
            Some(Sha::of(b"old"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_notice_publishes_an_in_place_edit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let path = folder.root.join("edit");
        fs::write(&path, b"old")?;
        let mut scanned = folder.scanned.subscribe();
        let notices = Arc::new(Notices::default());
        let watcher = tokio::spawn(folder.clone().watch_with(notices.clone(), false));
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            scanned
                .wait_for(|ready| *ready)
                .await
                .map_err(|_| "watch did not start")?;
            let parent_time = folder.root.metadata()?.modified()?;
            let mut latest = folder.latest.subscribe();
            let mut state = folder.state.lock().await;
            let old = state.index.get("edit").ok_or("missing")?.entry.clone();
            fs::write(&path, b"new")?;
            let mut stamp = DiskStamp::of_path(&path, &path.symlink_metadata()?);
            stamp.rights = stamp.rights.filter(|_| folder.usual.is_some());
            // With matching metadata and no recheck request, a poll would
            // skip the file. The native notice must cause the publication.
            state.index.put(Update {
                path: "edit".into(),
                entry: old,
                disk: Some(stamp),
                fresh: false,
                from: None,
            });
            drop(state);
            notices.enqueue(&folder.root, [path.as_path()]);
            latest
                .changed()
                .await
                .map_err(|_| "watch ended before publication")?;
            assert_eq!(folder.root.metadata()?.modified()?, parent_time);
            assert_eq!(
                entry(&folder, "edit").await.map(|entry| entry.sha256),
                Some(Sha::of(b"new"))
            );
            Ok(())
        })
        .await;
        watcher.abort();
        let _ = watcher.await;
        result.map_err(|_| Failure::from("in-place edit was not published"))?
    }

    #[tokio::test]
    async fn a_scan_finds_new_changed_touched_and_deleted_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let at = |name: &str| folder.root.join(name);
        fs::create_dir_all(at("sub/deep"))?;
        fs::write(at("hello.txt"), b"hello")?;
        fs::write(at("sub/deep/nested.bin"), b"0123")?;
        fs::write(at(".ignored"), b"secret")?;
        assert!(folder.refresh().await?);
        assert_eq!(folder.state.lock().await.index.len(), 2);
        let first = entry(&folder, "hello.txt").await.ok_or("missing")?;
        assert_eq!((first.sha256, first.size), (Sha::of(b"hello"), 5));
        assert_eq!((first.version, first.origin), (clock(&[(A, 1)]), device(A)));

        // Only its time changes, which nobody needs to hear.
        let revision = folder.state.lock().await.index.revision();
        let old = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        fs::OpenOptions::new()
            .write(true)
            .open(at("hello.txt"))?
            .set_modified(old)?;
        assert!(folder.refresh().await?);
        assert_eq!(folder.state.lock().await.index.revision(), revision);

        fs::write(at("hello.txt"), b"HELLO")?;
        fs::remove_dir_all(at("sub"))?;
        folder.refresh().await?;
        let second = entry(&folder, "hello.txt").await.ok_or("missing")?;
        assert_eq!(second.version, clock(&[(A, 2)]));
        assert_eq!(second.sha256, Sha::of(b"HELLO"));
        let nested = entry(&folder, "sub/deep/nested.bin").await;
        assert!(nested.is_some_and(|e| e.deleted && e.version == clock(&[(A, 2)])));

        // A quiet folder stays quiet, once its files are no longer new.
        tokio::time::sleep(Duration::from_millis(150)).await;
        folder.refresh().await?;
        assert!(!folder.refresh().await?);
        // The same after a restart.
        drop(folder);
        let folder = super::super::tests::folder(dir.path())?;
        assert!(!folder.refresh().await?);
        let again = entry(&folder, "hello.txt").await.ok_or("missing")?;
        assert_eq!(again.version, clock(&[(A, 2)]));
        Ok(())
    }

    #[tokio::test]
    async fn a_change_in_the_same_moment_is_not_missed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let path = folder.root.join("a.txt");
        for text in ["one", "two", "six"] {
            fs::write(&path, text)?;
            // A file system with a coarse clock gives both the same time.
            let now = std::time::UNIX_EPOCH + Duration::from_secs(disk::now_ms() / 1000);
            fs::OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_modified(now)?;
            folder.refresh().await?;
            let found = entry(&folder, "a.txt").await.map(|e| e.sha256);
            assert_eq!(found, Some(Sha::of(text.as_bytes())));
        }
        Ok(())
    }

    #[tokio::test]
    async fn links_are_left_out_and_protect_what_was_there() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        put(&folder, "sub/keep.txt", live(b"keep", 1, A, &[(A, 1)])).await;
        put(&folder, "sub.txt", live(b"gone", 1, A, &[(A, 1)])).await;
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir()?;
            fs::write(outside.path().join("keep.txt"), b"do not leak")?;
            std::os::unix::fs::symlink(outside.path(), folder.root.join("sub"))?;
            folder.refresh().await?;
            assert!(
                entry(&folder, "sub/keep.txt")
                    .await
                    .is_some_and(|e| !e.deleted)
            );
            assert!(entry(&folder, "sub.txt").await.is_some_and(|e| e.deleted));
            assert_eq!(folder.state.lock().await.index.len(), 2);
        }
        Ok(())
    }

    #[tokio::test]
    async fn what_arrives_during_a_scan_is_not_taken_for_deleted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("old.txt"), b"old")?;
        folder.refresh().await?;
        let looking = folder.clone();
        let (differences, before) = blocking(move || looking.look()).await?;
        assert!(differences.missing.is_empty());

        // The listing is done. Now another device sends two files.
        let new = live(b"new", 1000, B, &[(B, 1)]);
        let newer = live(b"newer", 2000, B, &[(A, 1), (B, 1)]);
        put(&folder, "new.txt", new.clone()).await;
        put(&folder, "old.txt", newer.clone()).await;
        let mut stale = Listing::default();
        let stamp = DiskStamp::default();
        let path = "old.txt".into();
        let usual = None;
        stale.files.push(Found { path, stamp, usual });
        let found = stale.files.clone();
        let state = folder.state.lock().await;
        let differences = compare(&state.index, &mut stale, before, &HashSet::new(), |_, _| {
            false
        });
        drop(state);
        assert!(differences.raced && differences.missing.is_empty() && differences.read.is_empty());
        // The same if they arrive while the scan reads.
        let read = found.into_iter();
        let read = read.map(|found| Read::new(found, (Sha::of(b"old"), false)));
        let (saving, read) = (folder.clone(), read.collect());
        blocking(move || saving.save_scan(read, vec!["new.txt".into()], before)).await?;
        assert_eq!(entry(&folder, "new.txt").await, Some(new));
        assert_eq!(entry(&folder, "old.txt").await, Some(newer));
        Ok(())
    }

    #[tokio::test]
    async fn an_unmounted_folder_deletes_nothing_elsewhere() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        fs::write(folder.root.join("keep.txt"), b"keep")?;
        folder.refresh().await?;
        // An unmounted drive leaves its empty mount point behind.
        fs::remove_file(folder.root.join("keep.txt"))?;
        fs::remove_file(folder.root.join(STATE_FILE))?;
        assert!(folder.refresh().await.is_err());
        assert!(entry(&folder, "keep.txt").await.is_some_and(|e| !e.deleted));
        Ok(())
    }

    #[test]
    fn a_full_folder_names_what_it_leaves_out_and_still_sees_deletions() {
        const MOST: usize = 50;
        let mut index = index(&[]);
        set_most(&mut index, MOST);
        for i in 0..MOST {
            index.put(update(&format!("f{i:02}"), live(b"x", 1, A, &[(A, 1)])));
        }
        let look = |names: &[(&str, u64)]| {
            let mut listing = Listing::default();
            let old = (1..MOST).map(|i| (format!("f{i:02}"), 1));
            let new = names.iter().map(|(name, size)| ((*name).to_owned(), *size));
            for (path, size) in old.chain(new) {
                let mut stamp = DiskStamp::default();
                stamp.size = size;
                let (path, usual) = (path.into(), None);
                listing.files.push(Found { path, stamp, usual });
            }
            let mut found = compare(
                &index,
                &mut listing,
                index.revision(),
                &HashSet::new(),
                |_, _| false,
            );
            assert_eq!(found.missing, [("f00".into(), 1, Sha::of(b"x"))]);
            let new = found.read.split_off(MOST - 1);
            let new = new.iter().map(|found| found.path.to_string());
            (new.collect::<Vec<_>>(), found.left_out, found.full)
        };
        // The one that is gone makes room for another one.
        let (new, left_out, full) = look(&[("new1", 5)]);
        assert_eq!((new, left_out, full), (vec!["new1".into()], None, false));
        let (new, left_out, full) = look(&[("new1", 5), ("new2", 5), ("new3", 5)]);
        assert_eq!((new, full), (vec!["new1".to_owned()], true));
        assert_eq!(left_out, Some((2, "new2".into())));
        // Any of those with its size can be the missing one. All of them have
        // to be read, and there is no room for one that certainly is not.
        let (new, left_out, _) = look(&[("new1", 5), ("new2", 1), ("new3", 1)]);
        assert_eq!(new, ["new2", "new3"]);
        assert_eq!(left_out, Some((1, "new1".into())));
    }

    /// A folder with as many files as a list takes.
    async fn full_folder(dir: &tempfile::TempDir, most: usize) -> Result<Arc<Folder>> {
        let folder = folder(dir.path())?;
        set_most(&mut folder.state.lock().await.index, most);
        fs::create_dir(folder.root.join("top"))?;
        for i in 0..most {
            fs::write(
                folder.root.join(format!("top/{i:02}")),
                format!("text {i:02}"),
            )?;
        }
        folder.refresh().await?;
        Ok(folder)
    }
    /// The names of all files and their texts, as the list has them.
    async fn listed(folder: &Folder) -> BTreeMap<String, Sha> {
        let state = folder.state.lock().await;
        let live = state.index.iter().filter(|(_, r)| !r.entry.deleted);
        live.map(|(path, r)| (path.to_string(), r.entry.sha256))
            .collect()
    }

    /// Before, the old names still counted, and most of the files were deleted
    /// on other devices.
    #[tokio::test]
    async fn a_full_folder_can_get_another_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = full_folder(&dir, 40).await?;
        let texts: Vec<_> = listed(&folder).await.into_values().collect();
        fs::rename(folder.root.join("top"), folder.root.join("moved"))?;
        folder.refresh().await?;
        let after = listed(&folder).await;
        assert!(after.keys().all(|path| path.starts_with("moved/")));
        assert_eq!(after.into_values().collect::<Vec<_>>(), texts);
        assert!(folder.warned.lock().is_ok_and(|said| said.is_empty()));
        Ok(())
    }

    /// Whatever others would delete now can be a file that is only left out.
    #[tokio::test]
    async fn no_moved_file_ends_while_its_new_name_is_left_out() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = full_folder(&dir, 40).await?;
        let before = listed(&folder).await;
        fs::rename(folder.root.join("top"), folder.root.join("moved"))?;
        // These have the same size, and their names come first.
        for i in 0..30 {
            fs::write(folder.root.join(format!("a{i:02}")), format!("mine {i:02}"))?;
        }
        fs::remove_file(folder.root.join("moved/07"))?;
        folder.refresh().await?;
        let after = listed(&folder).await;
        assert_eq!(after.len(), 40);
        for (path, text) in &before {
            let moved = after
                .iter()
                .any(|(new, t)| new.starts_with("moved/") && t == text);
            assert_eq!(moved, path != "top/07", "{path}");
        }
        // The deleted one is really gone, and one new file has its place.
        assert_eq!(after.keys().filter(|path| path.starts_with('a')).count(), 1);
        let said = folder.warned.lock().map(|said| format!("{said:?}"));
        assert!(said.is_ok_and(|said| said.contains("28 more (the folder is full)")));

        // One that nobody can read may be the missing one.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let rights = |mode| fs::Permissions::from_mode(mode);
            fs::rename(folder.root.join("moved/08"), folder.root.join("odd"))?;
            fs::set_permissions(folder.root.join("odd"), rights(0))?;
            if fs::read(folder.root.join("odd")).is_err() {
                folder.refresh().await?;
                assert!(listed(&folder).await.contains_key("moved/08"));
            }
            fs::set_permissions(folder.root.join("odd"), rights(0o644))?;
            folder.refresh().await?;
            let after = listed(&folder).await;
            assert!(!after.contains_key("moved/08") && after.contains_key("odd"));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_change_of_the_rights_is_a_change() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let path = folder.root.join("run.sh");
        let allow = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode));
        fs::write(&path, b"#!/bin/sh")?;
        allow(0o644)?;
        folder.refresh().await?;
        let first = entry(&folder, "run.sh").await.ok_or("missing")?;
        assert!(first.rights.is_usual());
        for (mode, executable, private) in [
            (0o755, true, false),
            (0o700, true, true),
            (0o600, false, true),
            (0o644, false, false),
        ] {
            let seen = folder.state.lock().await.index.revision();
            allow(mode)?;
            folder.refresh().await?;
            let now = entry(&folder, "run.sh").await.ok_or("missing")?;
            let wanted = Rights {
                executable,
                private,
            };
            assert_eq!(now.rights.rights(), wanted);
            // The content is as old as before, so this never makes a conflict.
            assert_eq!(
                (&now.version, now.mtime_ms),
                (&first.version, first.mtime_ms)
            );
            let state = folder.state.lock().await;
            assert_eq!(state.index.since(seen).count(), 1, "others hear of it");
        }
        // Bits that others never hear of are no change.
        let seen = folder.state.lock().await.index.revision();
        allow(0o664)?;
        folder.refresh().await?;
        assert_eq!(folder.state.lock().await.index.revision(), seen);

        // A new content keeps the rights, and so does a new file in its place.
        allow(0o755)?;
        folder.refresh().await?;
        let before = entry(&folder, "run.sh").await.ok_or("missing")?;
        fs::write(&path, b"#!/bin/sh -e")?;
        folder.refresh().await?;
        let after = entry(&folder, "run.sh").await.ok_or("missing")?;
        assert!(after.rights == before.rights && after.version != before.version);
        fs::remove_file(&path)?;
        folder.refresh().await?;
        fs::write(&path, b"a text")?;
        folder.refresh().await?;
        let again = entry(&folder, "run.sh").await.ok_or("missing")?;
        assert!(again.rights > before.rights && !again.rights.rights().executable);
        Ok(())
    }

    /// Such as Windows, or a USB stick.
    #[tokio::test]
    async fn a_disk_without_rights_passes_on_what_it_heard() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut folder = folder(dir.path())?;
        Arc::get_mut(&mut folder).ok_or("alone")?.usual = None;
        let at = |name: &str| folder.root.join(name);
        for name in ["run.sh", "old.sh"] {
            fs::write(at(name), name)?;
        }
        folder.refresh().await?;
        let rights = Agreed::default().changed(Rights {
            executable: true,
            private: true,
        });
        for name in ["run.sh", "old.sh"] {
            let known = entry(&folder, name).await.ok_or("missing")?;
            assert!(known.rights.is_usual());
            let mut state = folder.state.lock().await;
            let disk = state.index.get(name).and_then(|record| record.disk);
            assert!(disk.is_some_and(|disk| disk.rights.is_none()));
            let heard = SyncEntry { rights, ..known };
            state.index.put(Update {
                disk,
                ..update(name, heard)
            });
        }
        fs::write(at("run.sh"), b"edited here")?;
        fs::rename(at("old.sh"), at("new.sh"))?;
        folder.refresh().await?;
        for name in ["run.sh", "new.sh"] {
            let now = entry(&folder, name).await.ok_or("missing")?;
            assert_eq!(now.rights.rights(), rights.rights(), "{name}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn new_names_are_known_before_the_old_ones_end() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let at = |name: &str| folder.root.join(name);
        fs::write(at("Readme.md"), b"case")?;
        fs::write(at("old.txt"), b"moved")?;
        folder.refresh().await?;
        fs::rename(at("Readme.md"), at("README.md"))?;
        fs::rename(at("old.txt"), at("new.txt"))?;
        let before = folder.state.lock().await.index.revision();
        folder.refresh().await?;
        let state = folder.state.lock().await;
        let order: Vec<_> = state
            .index
            .since(before)
            .map(|(p, _)| p.to_owned())
            .collect();
        assert_eq!(order.len(), 4);
        // They come in one step. A name that differs only in case ends first.
        let place = |name: &str| order.iter().position(|p| p == name);
        assert!(place("Readme.md") < place("README.md"));
        Ok(())
    }

    /// Several devices can move it at once, for example because a folder has a new
    /// name. A second file must not get another name from each of them.
    #[tokio::test]
    async fn a_file_that_moves_keeps_its_author() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let at = |name: &str| folder.root.join(name);
        fs::write(at("old"), "theirs")?;
        put(&folder, "old", live(b"theirs", 1, B, &[(B, 1)])).await;
        folder.refresh().await?;
        let author = async |name| entry(&folder, name).await.map(|entry| entry.origin);
        fs::rename(at("old"), at("new"))?;
        folder.refresh().await?;
        assert_eq!(author("new").await, Some(device(B)));
        assert_eq!(author("old").await, Some(device(A)), "it ended here");
        // With another text it is another matter.
        fs::remove_file(at("new"))?;
        fs::write(at("New"), "ours")?;
        folder.refresh().await?;
        assert_eq!(author("New").await, Some(device(A)));
        Ok(())
    }

    #[tokio::test]
    async fn a_file_and_a_folder_can_take_each_others_names() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let at = |name: &str| folder.root.join(name);
        fs::write(at("page"), b"a file")?;
        fs::create_dir(at("pack"))?;
        fs::write(at("pack/part"), b"part")?;
        folder.refresh().await?;
        fs::remove_file(at("page"))?;
        fs::create_dir(at("page"))?;
        fs::write(at("page/index"), b"in a folder")?;
        fs::remove_dir_all(at("pack"))?;
        fs::write(at("pack"), b"now a file")?;
        folder.refresh().await?;
        for (path, there) in [
            ("page", false),
            ("page/index", true),
            ("pack/part", false),
            ("pack", true),
        ] {
            let entry = entry(&folder, path).await.ok_or("missing")?;
            assert_eq!(entry.deleted, !there, "{path}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn leynets_own_folders_are_left_out_and_forgotten() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = init_sync_root(dir.path())?;
        let homes = || Homes::new(vec![root.join("Local/leynet")]);
        let folder = folder_with(dir.path(), homes())?;
        let write = |name: &str| {
            let path = root.join(name);
            fs::create_dir_all(path.parent().ok_or("parent")?)?;
            Ok::<_, Failure>(fs::write(path, format!("{name:32.32}"))?)
        };
        let fine = ["Local/fine", "app/notes", "other/notes"];
        fine.iter().try_for_each(|name| write(name))?;
        write("other/profile/settings.json")?;
        folder.refresh().await?;
        assert_eq!(folder.state.lock().await.index.live(), 4);
        for name in [
            "Local/leynet/identity.key",
            "Local/leynet/profiles/x/identity.key",
            // Somebody else's, which this program finds by its mark.
            &format!("other/profile/{}", crate::home::MARK),
            // Another program can have such a file. Only this one stays here.
            "app/identity.key",
        ] {
            write(name)?;
        }
        // An older version of this program had sent one of them.
        let key = live(&[7; 32], 1, A, &[(A, 1)]);
        put(&folder, "Local/leynet/identity.key", key.clone()).await;
        folder.refresh().await?;
        let names = |folder: &Folder| -> Vec<_> {
            let state = folder.state.try_lock().expect("free");
            state
                .index
                .iter()
                .map(|(path, _)| path.to_string())
                .collect()
        };
        assert_eq!(names(&folder), fine);
        // They are forgotten, so nobody hears that they were deleted.
        fs::remove_dir_all(root.join("other/profile"))?;
        fs::remove_dir_all(root.join("Local/leynet"))?;
        folder.refresh().await?;
        assert_eq!(names(&folder), fine);
        assert_eq!(folder.state.lock().await.index.live(), 3);

        // The list on the disk forgets them as well, even without a scan.
        put(&folder, "Local/leynet/identity.key", key.clone()).await;
        put(&folder, "app/identity.key", key).await;
        drop(folder);
        assert_eq!(names(&*folder_with(dir.path(), homes())?), fine);
        Ok(())
    }

    #[tokio::test]
    async fn a_large_file_that_moves_is_never_missing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = folder(dir.path())?;
        let film = fs::File::create(folder.root.join("film"))?;
        film.set_len(LARGE)?;
        // Nobody is writing it any more.
        let long_ago = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        film.set_modified(long_ago)?;
        drop(film);
        fs::write(folder.root.join("small"), b"small")?;
        while entry(&folder, "film").await.is_none() {
            folder.refresh().await?;
        }
        fs::rename(folder.root.join("film"), folder.root.join("holiday"))?;
        fs::remove_file(folder.root.join("small"))?;
        loop {
            folder.refresh().await?;
            let state = folder.state.lock().await;
            assert!(!state.index.is_live("small"), "others need not wait");
            let (old, new) = (state.index.is_live("film"), state.index.is_live("holiday"));
            assert!(old != new, "others would delete it and get it again");
            if new {
                return Ok(());
            }
        }
    }

    #[test]
    fn an_old_name_ends_together_with_the_new_one() {
        let (one, two) = (Sha::of(b"one"), Sha::of(b"two"));
        let mut missing = Missing::default();
        for (path, content) in [("Docs/a", one), ("old/b", one), ("old/c", two)] {
            missing.add(path.into(), 3, content);
        }
        let mut follow = |path: &str, content: &Sha| -> Vec<String> {
            let old = missing.follow(path, content);
            old.iter().map(|path| path.to_string()).collect()
        };
        // First the same name in another case, also with another content.
        assert_eq!(follow("docs/A", &two), ["Docs/a"]);
        assert_eq!(follow("new/b", &one), ["old/b"]);
        assert!(follow("new/b2", &one).is_empty());
        // A file that nobody could read may be the last one.
        missing.doubtful.insert(3);
        assert!(missing.gone().is_empty());
        missing.add("old/d".into(), 4, one);
        assert_eq!(missing.gone(), ["old/d".into()]);
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn a_name_in_another_form_is_the_same_file_only_if_the_disk_says_so() {
        let (usual, raw) = ("caf\u{e9}/\u{fc}", "cafe\u{301}/u\u{308}");
        let entry = |text: &[u8]| live(text, 1, A, &[(A, 1)]);
        let stamp = |size: u64| -> DiskStamp {
            let text = format!(r#"{{"size":{size},"mtime_secs":7,"mtime_nanos":7}}"#);
            serde_json::from_str(&text).expect("a stamp")
        };
        let listing = |names: &[(&str, u64)]| {
            let found = names.iter().map(|(path, size)| {
                let usual: Box<str> = names::composed(path).into();
                Found {
                    path: (*path).into(),
                    stamp: stamp(*size),
                    usual: (*usual != **path).then_some(usual),
                }
            });
            let files = found.collect();
            Listing {
                files,
                ..Default::default()
            }
        };
        let look = |listed: &str, names: &[(&str, u64)], one_file: bool| {
            let mut index = index(&[]);
            index.put(Update {
                disk: Some(stamp(5)),
                ..update(listed, entry(b"known"))
            });
            let now = index.revision();
            let found = compare(&index, &mut listing(names), now, &HashSet::new(), |_, _| {
                one_file
            });
            let read = found.read.into_iter().map(|found| found.path.into());
            let read: Vec<String> = read.collect();
            (read, found.missing.len())
        };
        let nothing = || (Vec::new(), 0);
        // Whatever form the list and the disk have, it is this file.
        for listed in [usual, raw] {
            assert_eq!(look(listed, &[(raw, 5)], true), nothing());
            assert_eq!(look(listed, &[(usual, 5)], true), nothing());
            let changed = look(listed, &[(raw, 6)], true);
            assert_eq!(changed, (vec![listed.to_owned()], 0));
        }
        // A new one gets the usual name.
        assert_eq!(look("x", &[(raw, 5)], true), (vec![usual.to_owned()], 1));
        // This disk has two files, and each keeps its name.
        let both = look(usual, &[(raw, 7), (usual, 5)], false);
        assert_eq!(both, (vec![raw.to_owned()], 0));
        assert_eq!(look("x", &[(raw, 5)], false), (vec![raw.to_owned()], 1));
    }
}

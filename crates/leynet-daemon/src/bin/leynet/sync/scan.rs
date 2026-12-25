//! Finds out what changed in the folder on this device.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use super::disk::{self, DiskStamp, Found, Listing, Safe};
use super::entry::{Clock, Device, Sha, SyncEntry};
use super::find::Finder;
use super::index::{Index, MAX_FILES, Record, Update};
use super::{Folder, blocking};
use crate::Result;

/// The shortest time between two looks at the folder.
const TICK: Duration = Duration::from_millis(500);
/// The longest time until a change inside a file is noticed.
const LONGEST: Duration = Duration::from_secs(30);
/// The longest pause after a scan, however long that took.
const PAUSE: Duration = Duration::from_secs(2);
/// How long the folder counts as being worked on after a change.
const BUSY: Duration = Duration::from_secs(30);
/// Larger files are read on the side, so that others do not wait for them.
const LARGE: u64 = 256 * 1024 * 1024;
/// How long such a file has to be left alone first. Reading one that a program
/// keeps writing would never end.
const LARGE_QUIET_MS: u64 = 10_000;
/// How much is read before the others may hear of it.
const BATCH: Duration = Duration::from_secs(1);
const BATCH_FILES: usize = 2048;

/// A large file that is being read.
pub struct Reading {
    found: Found,
    job: JoinHandle<Result<Option<(Sha, bool)>>>,
}

/// What a listing shows to be different from the index.
#[derive(Debug, Default)]
struct Differences {
    read: Vec<Found>,
    missing: Vec<Arc<str>>,
    left_out: Option<(usize, String)>,
    /// Something changed during the scan. The next one has to look again.
    raced: bool,
}

/// `before` is the revision from before the listing. Files that another device
/// sent since then may be absent from it.
fn compare(index: &Index, listing: &mut Listing, before: u64) -> Differences {
    let mut out = Differences::default();
    let (mut room, mut left_out) = (MAX_FILES.saturating_sub(index.live()), 0);
    let mut known = index.iter().peekable();
    let mut missing = |path: &Arc<str>, revision: u64, raced: &mut bool| {
        if revision > before {
            *raced = true;
        } else {
            out.missing.push(path.clone());
        }
    };
    // Both are sorted by path.
    for found in std::mem::take(&mut listing.files) {
        while let Some((path, record)) = known.next_if(|(path, _)| ***path < *found.path) {
            if !record.entry.deleted {
                missing(path, record.revision, &mut out.raced);
            }
        }
        let record = known.next_if(|(path, _)| ***path == *found.path);
        match record.map(|(_, record)| record) {
            Some(record) if record.revision > before => out.raced = true,
            Some(record) if !record.entry.deleted => {
                if record.disk != Some(found.stamp) || record.fresh {
                    out.read.push(found);
                }
            }
            _ if room == 0 => {
                left_out += 1;
                out.left_out.get_or_insert((0, found.path)).0 = left_out;
            }
            _ => {
                room -= 1;
                out.read.push(found);
            }
        }
    }
    for (path, record) in known.filter(|(_, record)| !record.entry.deleted) {
        missing(path, record.revision, &mut out.raced);
    }
    if listing.partial {
        out.missing.clear();
    }
    let skipped = &listing.skipped;
    let is_skipped = |path: &str| {
        let folders = path.match_indices('/').filter_map(|(at, _)| path.get(..at));
        skipped.contains(path) || folders.into_iter().any(|folder| skipped.contains(folder))
    };
    out.missing.retain(|path| !is_skipped(path));
    out
}

/// The new state of a file that was read here.
fn read_here(index: &Index, own: Device, path: &str, stamp: DiskStamp, sha: Sha) -> SyncEntry {
    let version = match index.get(path).map(|record| &record.entry) {
        // Only its time changed.
        Some(entry) if !entry.deleted && entry.sha256 == sha => return entry.clone(),
        Some(entry) => entry.version.bumped(own),
        None => Clock::first(own),
    };
    SyncEntry {
        sha256: sha,
        size: stamp.size,
        mtime_ms: stamp.mtime_ms(),
        deleted: false,
        version,
        origin: own,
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
        // A file whose name only changed its case appears together with the end
        // of the old name. Otherwise others would take the two for a conflict.
        let mut missing: HashMap<String, Vec<Arc<str>>> = HashMap::new();
        for path in differences.missing {
            missing.entry(path.to_lowercase()).or_default().push(path);
        }
        let mut waiting = differences.read.into_iter();
        loop {
            let folder = self.clone();
            let (left, gone, saved) = blocking(move || {
                let (started, mut finder) = (Instant::now(), Finder::new(&folder.root));
                while done.len() < BATCH_FILES && started.elapsed() < BATCH {
                    let Some(found) = waiting.next() else { break };
                    let read = disk::read_found(&mut finder, &found);
                    if let Some((sha, fresh)) = folder.readable(&found, read) {
                        done.push((found, sha, fresh));
                    }
                }
                let mut gone = Vec::new();
                if !missing.is_empty() {
                    let names = done.iter().map(|(found, ..)| found.path.to_lowercase());
                    gone.extend(names.filter_map(|name| missing.remove(&name)).flatten());
                }
                if waiting.len() == 0 {
                    gone.extend(missing.drain().flat_map(|(_, paths)| paths));
                }
                let saved = folder.save_scan(done, gone, before)?;
                Ok((waiting, missing, saved))
            })
            .await?;
            changed |= saved;
            if left.len() == 0 {
                return Ok((changed, cost));
            }
            (waiting, missing, done) = (left, gone, Vec::new());
        }
    }

    fn look(&self) -> Result<(Differences, u64)> {
        let before = self.state.blocking_lock().index.revision();
        let mut listing = disk::list(&self.root)?;
        let mut left_out = std::mem::take(&mut listing.left_out);
        let differences = {
            let state = self.state.blocking_lock();
            // Afterwards, because a drive can go away in between.
            state.store.check()?;
            compare(&state.index, &mut listing, before)
        };
        if let Ok(mut folders) = self.folders.lock() {
            *folders = listing.folders;
        }
        left_out.extend(
            differences
                .left_out
                .clone()
                .map(|out| ("the folder is full", out)),
        );
        for (why, (count, path)) in left_out {
            let more = match count {
                1 => String::new(),
                _ => format!(" and {} more", count - 1),
            };
            self.warn_once(format!("Not synced: {}{more} ({why}).", disk::shown(&path)));
        }
        Ok((differences, before))
    }

    /// Says so if a file cannot be read at all.
    fn readable(&self, found: &Found, read: Result<Option<(Sha, bool)>>) -> Option<(Sha, bool)> {
        read.unwrap_or_else(|e| {
            self.warn_once(format!("Could not read {}: {e}", disk::shown(&found.path)));
            None
        })
    }

    /// Reads one large file at a time. Returns it once it was read.
    async fn read_large(&self, mut large: Vec<Found>) -> Option<(Found, Sha, bool)> {
        let now = disk::now_ms();
        large.retain(|found| now.abs_diff(found.stamp.mtime_ms()) > LARGE_QUIET_MS);
        let mut reading = self.reading.lock().await;
        let mut done = None;
        if let Some(Reading { found, job }) = reading.take_if(|r| r.job.is_finished()) {
            let read = job.await.unwrap_or(Ok(None));
            let read = self.readable(&found, read);
            done = read.map(|(sha, fresh)| (found, sha, fresh));
        }
        if let Some((found, ..)) = &done {
            large.retain(|other| other.path != found.path);
        }
        if reading.is_none() && !large.is_empty() {
            let (found, root) = (large.remove(0), self.root.clone());
            let file = found.clone();
            let job = tokio::task::spawn_blocking(move || {
                disk::read_found(&mut Finder::new(&root), &file)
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

    fn save_scan(
        &self,
        read: Vec<(Found, Sha, bool)>,
        gone: Vec<Arc<str>>,
        before: u64,
    ) -> Result<bool> {
        // A program can delete a file and write it again right away.
        let mut finder = Finder::new(&self.root);
        let mut absent = |path: &Arc<str>| finder.look(path).is_ok_and(|spot| spot.is_absent());
        let gone: Vec<_> = gone.into_iter().filter(|path| absent(path)).collect();
        if read.is_empty() && gone.is_empty() {
            return Ok(false);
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
        let mut updates = Vec::with_capacity(read.len() + gone.len());
        for path in gone.iter().filter(|path| known(&state.index, path)) {
            let Some(record) = state.index.get(path).filter(|r| !r.entry.deleted) else {
                continue;
            };
            updates.push(Update {
                path: path.to_string(),
                entry: record.entry.removed(self.own, disk::now_ms()),
                disk: None,
                fresh: false,
                from: None,
            });
        }
        for (Found { path, stamp }, sha, fresh) in read {
            if known(&state.index, &path) {
                updates.push(Update {
                    entry: read_here(&state.index, self.own, &path, stamp, sha),
                    path,
                    disk: Some(stamp),
                    fresh,
                    from: None,
                });
            }
        }
        let any = skipped || !updates.is_empty();
        // Another device must never hear a number that a power cut takes back.
        // The next change would then get the same one.
        self.save(&mut state, updates, Safe::ForGood)?;
        Ok(any)
    }

    /// Keeps the list up to date for as long as `leynet up` runs. A look at
    /// every file takes time in a large folder, so a quiet one gets it less
    /// often. New and removed files show in the folders at once.
    pub async fn watch(self: Arc<Self>) -> Result<()> {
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
                }
                Err(e) => self.warn_once(format!("Could not read the folder: {e}")),
            }
            let now = Instant::now();
            let share = if now < busy_until { 10 } else { 50 };
            let next = now + (cost * share).clamp(TICK, LONGEST);
            tokio::time::sleep((cost * 4).clamp(TICK, PAUSE)).await;
            while Instant::now() < next && !self.large_is_read().await {
                let folder = self.clone();
                let looked = blocking(move || {
                    let started = Instant::now();
                    let changed = folder.folders.lock().is_ok_and(|folders| folders.changed());
                    Ok((changed, started.elapsed()))
                });
                let (changed, cost) = looked.await?;
                if changed {
                    break;
                }
                tokio::time::sleep((cost * 50).clamp(TICK, PAUSE)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::entry::tests::{A, B, clock, device, live};
    use super::super::index::tests::{index, update};
    use super::super::store::STATE_FILE;
    use super::super::tests::{entry, folder, put};
    use super::*;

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
        let path = "old.txt".to_owned();
        stale.files.push(Found { path, stamp });
        let found = stale.files.clone();
        let differences = compare(&folder.state.lock().await.index, &mut stale, before);
        assert!(differences.raced && differences.missing.is_empty() && differences.read.is_empty());
        // The same if they arrive while the scan reads.
        let read = found.into_iter().map(|f| (f, Sha::of(b"old"), false));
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
        let entry = live(b"x", 1, A, &[(A, 1)]);
        let mut index = index(&[]);
        for i in 0..MAX_FILES {
            index.put(update(&format!("f{i:06}"), entry.clone()));
        }
        let mut listing = Listing::default();
        let names = (1..MAX_FILES).map(|i| format!("f{i:06}"));
        for path in names.chain(["new1".into(), "new2".into()]) {
            let stamp = DiskStamp::default();
            listing.files.push(Found { path, stamp });
        }
        let found = compare(&index, &mut listing, index.revision());
        assert_eq!(found.left_out, Some((2, "new1".into())));
        assert_eq!(found.missing, ["f000000".into()]);
        assert_eq!(found.read.len(), MAX_FILES - 1, "their times are not known");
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
}
